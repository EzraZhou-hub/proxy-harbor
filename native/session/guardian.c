// Proxy Harbor session guardian. System APIs only; no third-party SDK.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <tlhelp32.h>
#include <wchar.h>
#include <wctype.h>
#include <winhttp.h>
#include <lm.h>
#include "account.h"
#include "tcp_path.h"
#include "system_dns.h"
#ifdef PH_CLAUDE_MSIX
#include <objbase.h>
#include "claude_msix.h"
#endif
#ifdef PH_CLAUDE_TAKEOVER
#include "claude_takeover.h"
#include "cowork.h"
static CLAUDE_TAKEOVER takeover;
static wchar_t cowork_path[1024];
#endif

#define MAX_IMAGES 64
#define BASE_RULES 6
#define MAX_SESSION_RULES 10
#define MAX_CONDITIONS 4
// In current-user takeover the session identity is the user's own SID, so
// a SID-only rule would block every program the user runs. Child
// processes are therefore covered per image instead: each distinct
// descendant image of the managed root gets the same rule set as the
// root, scoped to image + session SID. Slots in the filter-key space
// start at image_count, so component filters never collide with the
// root image, the emergency set or the proxy-owner filters.
#define INITIAL_COMPONENTS 128u
// Bound peak allocation and the 32-bit rule-key arithmetic, including recovery.
#define COMPONENT_MEMORY_BUDGET (32u * 1024u * 1024u)
#define DEFAULT_PROXY_PORT 10808
// Only change the normal start-to-start interval for current-user takeover.
// The per-site deadline, failure retry and terminal dual-site fault are independent.
#define EXIT_ATTEMPT_MS 5000
#define EXIT_INTERVAL_MS 5000
#define LEGACY_EXIT_INTERVAL_MS 10000
#define EXIT_RETRY_MS 4000
#define EXIT_MAX_AGE_MS 60000
#define EXIT_FAILURE_LIMIT 3
#define EXIT_HISTORY 6
// The client image may reach loopback for local preview servers and MCP
// bridges. Neither address leaves the host, so the explicit proxy still owns
// every off-host path. IPv6 needs explicit entries because localhost can
// resolve to ::1 before 127.0.0.1.
static FWP_BYTE_ARRAY16 loopback_v6 = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
static FWP_BYTE_ARRAY16 mapped_loopback_v6 = {
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x7f, 0, 0, 1}};
static const wchar_t owner[] = L"Proxy Harbor managed session v1";
static wchar_t directory[1024], images[MAX_IMAGES][1024], mode[32];
static GUID session_id;
static unsigned image_count, proxy_port;
static DWORD expected_proxy_pid;
static ULONGLONG expected_proxy_created;
static DWORD parent_pid, child_pid, error_code;
static ULONGLONG parent_created;
static HANDLE engine, parent, job, lock_file, proxy_process, tun_process, proxy_job;
static FWP_BYTE_BLOB *app_ids[MAX_IMAGES];
static UINT64 root_ids[MAX_IMAGES][MAX_SESSION_RULES];
static unsigned installed;
typedef struct {
    wchar_t path[1024];
    FWP_BYTE_BLOB *app_id;
    UINT64 ids[MAX_SESSION_RULES];
    unsigned next; // One-based link; zero ends a bucket.
    BOOL reconstructed, verified;
} COMPONENT;
static COMPONENT *components;
static unsigned *buckets;
static unsigned component_count, component_capacity, component_growths, verified_count;
static struct {
    const char *phase;
    DWORD error;
    ULONGLONG scan_ms, verify_ms, block_ms, record_ms, install_ms, readback_ms, cleanup_ms;
} metrics;

static DWORD component_error_at(const char *phase, DWORD error) {
    if (error && !metrics.error) {
        metrics.phase = phase;
        metrics.error = error;
    }
    return error;
}

static unsigned path_bucket(const wchar_t *path, unsigned capacity) {
    unsigned hash = 2166136261u;
    while (*path)
        hash = (hash ^ (unsigned)towlower(*path++)) * 16777619u;
    return hash & (capacity - 1);
}

static unsigned find_component(const wchar_t *path) {
    unsigned link = component_capacity ? buckets[path_bucket(path, component_capacity)] : 0;
    for (; link; link = components[link - 1].next)
        if (!_wcsicmp(components[link - 1].path, path))
            return link - 1;
    return UINT_MAX;
}

static void index_component(unsigned i) {
    unsigned *head = &buckets[path_bucket(components[i].path, component_capacity)];
    components[i].next = *head;
    *head = i + 1;
}

static DWORD reserve_component(void) {
    if (component_count < component_capacity)
        return 0;
    unsigned capacity = component_capacity ? component_capacity * 2 : INITIAL_COMPONENTS;
    if (capacity <= component_capacity || capacity > COMPONENT_MEMORY_BUDGET / (sizeof(COMPONENT) + sizeof(unsigned)) ||
        capacity > (UINT_MAX - 0x50480000u) / 16u - MAX_IMAGES - 1)
        return ERROR_NOT_ENOUGH_MEMORY;
    COMPONENT *table = calloc(capacity, sizeof(*table));
    unsigned *index = calloc(capacity, sizeof(*index));
    if (!table || !index) {
        free(table);
        free(index);
        return ERROR_OUTOFMEMORY;
    }
    if (components) {
        memcpy(table, components, component_count * sizeof(*table));
        ++component_growths;
    }
    free(components);
    free(buckets);
    components = table;
    buckets = index;
    component_capacity = capacity;
    for (unsigned i = 0; i < component_count; ++i)
        index_component(i);
    return 0;
}

static UINT64 *rule_ids(unsigned slot) {
    return slot < image_count ? root_ids[slot] : components[slot - image_count].ids;
}

static char *journal_bytes;
static DWORD journal_capacity, journal_length;
static void free_components(void) {
    free(journal_bytes);
    journal_bytes = NULL;
    journal_capacity = journal_length = 0;
    for (unsigned i = 0; i < component_count; ++i)
        if (components[i].reconstructed)
            LocalFree(components[i].app_id);
        else if (components[i].app_id)
            FwpmFreeMemory0((void **)&components[i].app_id);
    free(components);
    free(buckets);
    components = NULL;
    buckets = NULL;
    component_count = component_capacity = verified_count = 0;
}
// Legacy 1.4.5 recovery only. New sessions never register a service filter.
static unsigned cowork_index = UINT_MAX;
static DWORD cowork_stop_error;
static ULONGLONG component_scan_due;
static NET_LUID tun_luid;
static NET_IFINDEX tun_index;
static BOOL lab, events_saved, emergency;
static BOOL user_identity, desktop_client, current_user, require_tun, system_dns_enabled, isolated;
static BOOL dedicated_proxy;
static SYSTEM_DNS_GUARD dns_guard;
static HANDLE dns_watch;
static SESSION_ACCOUNT account;
static PSECURITY_DESCRIPTOR account_descriptor;
static FWP_BYTE_BLOB account_security;
static FWP_BYTE_BLOB proxy_security;
static PSECURITY_DESCRIPTOR proxy_descriptor;
static FWP_BYTE_BLOB *proxy_app;
static HANDLE proxy_record;
static UINT32 previous_events;
static FILETIME began;
static char observed_exit[64], expected_exit[16];
static char blocked_at[32], block_direction[12], blocked_remote[64];
static UINT64 blocked_filter;
static unsigned blocked_protocol, blocked_remote_port;
static HANDLE stop_checks, exit_thread, exit_alarm, probe_now;
static BYTE proxy_sid[SECURITY_MAX_SID_SIZE];
static wchar_t proxy_image[1024];
enum exit_fault { EXIT_HEALTHY, EXIT_MISMATCH, EXIT_REPEATED_FAILURE, EXIT_EXPIRED, EXIT_START_FAILED, EXIT_BOTH_FAILED };
static SRWLOCK exit_lock = SRWLOCK_INIT;
// Borrowed only between verified Job assignment and teardown. Both the
// probe thread and supervisor access this handle under exit_lock.
static HANDLE armed_job;
static DWORD block_error;
// A probe that started before a new process or route was validated cannot
// authorize that binding. Only the probe thread performs network requests.
static BOOL holding;
static ULONGLONG probe_generation, verified_generation;
static struct exit_health {
    ULONGLONG last_check;
    SYSTEMTIME last_success_at;
    unsigned failures;
    enum exit_fault fault;
    const char *forced_stop;
    DWORD terminate_error;
} exit_health;
// A single round is overwritten on every probe, which left earlier incidents
// with no trace of whether one stall or a real outage stopped the session. The
// ring buffer keeps the recent rounds so a restart can be explained afterwards.
static SRWLOCK exit_history_lock = SRWLOCK_INIT;
static struct exit_history_entry {
    char checked[32];
    DWORD error;
    DWORD elapsed;
    unsigned failures;
    BOOL matches;
} exit_history[EXIT_HISTORY];
static unsigned exit_history_count, exit_history_next;
static SESSION_TCP_PEER unexpected_peer;
static BOOL diagnostics_pending;
#ifdef PH_CLAUDE_MSIX
static BOOL claude_msix;
static wchar_t claude_package[PACKAGE_FULL_NAME_MAX_LENGTH + 1];
#endif
static ULONGLONG creation(HANDLE process);
static BOOL ipv4_public(const char *text);
static BOOL verify_filters(void);

static void path_for(wchar_t *out, size_t size, const wchar_t *leaf) {
    swprintf_s(out, size, L"%ls\\%ls", directory, leaf);
}
static BOOL stop_requested(void) {
    wchar_t stop[1200];
    path_for(stop, ARRAYSIZE(stop), L"stop");
    return GetFileAttributesW(stop) != INVALID_FILE_ATTRIBUTES;
}
static BOOL write_file(const wchar_t *leaf, const char *data) {
    wchar_t path[1200];
    path_for(path, 1200, leaf);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE)
        return FALSE;
    DWORD length = (DWORD)strlen(data), written = 0;
    BOOL ok = WriteFile(f, data, length, &written, NULL) && written == length &&
              FlushFileBuffers(f);
    CloseHandle(f);
    return ok;
}
static struct exit_health exit_snapshot(void) {
    AcquireSRWLockShared(&exit_lock);
    struct exit_health health = exit_health;
    ReleaseSRWLockShared(&exit_lock);
    return health;
}
// Publish a permanent stop request before terminating. A slow WFP transaction
// must not hold up termination, and a later probe cannot clear this decision.
// The launcher still performs its normal stop and empty-Job confirmation.
static void force_stop_locked(const char *reason) {
    if (exit_health.forced_stop)
        return;
    exit_health.forced_stop = reason;
    if (exit_alarm)
        SetEvent(exit_alarm);
    if (armed_job && !TerminateJobObject(armed_job, 1))
        exit_health.terminate_error = GetLastError();
}

#ifdef PH_CLAUDE_TAKEOVER
static const char *force_takeover_stop(const char *reason) {
    AcquireSRWLockExclusive(&exit_lock);
    force_stop_locked(reason);
    const char *first = exit_health.forced_stop;
    ReleaseSRWLockExclusive(&exit_lock);
    return first;
}
#endif
static const char *exit_state(struct exit_health health) {
    if (health.fault == EXIT_MISMATCH)
        return "mismatch";
    if (health.fault != EXIT_HEALTHY)
        return "failed";
    return health.failures ? "retrying" : "ok";
}
static const char *exit_stop_cause(enum exit_fault fault) {
    switch (fault) {
    case EXIT_MISMATCH: return "address_mismatch";
    case EXIT_BOTH_FAILED: return "both_endpoints_failed";
    case EXIT_REPEATED_FAILURE: return "consecutive_failures";
    case EXIT_EXPIRED: return "verification_expired";
    case EXIT_START_FAILED: return "startup_probe_failed";
    default: return "";
    }
}
static void exit_timestamp(char out[32], const SYSTEMTIME *time) {
    out[0] = '\0';
    if (time->wYear)
        sprintf_s(out, 32, "%04u-%02u-%02uT%02u:%02u:%02uZ", time->wYear,
                  time->wMonth, time->wDay, time->wHour, time->wMinute, time->wSecond);
}
static void status(const char *state, const char *reason) {
    char json[3072], last_success[32];
    DWORD members = 0, peak = 0, growths = 0, retries = 0;
#ifdef PH_CLAUDE_TAKEOVER
    members = takeover.member_count;
    peak = takeover.member_peak;
    growths = takeover.member_growths;
    retries = takeover.member_retries;
#endif
    SYSTEMTIME now;
    struct exit_health health = exit_snapshot();
    exit_timestamp(last_success, &health.last_success_at);
    GetSystemTime(&now);
    sprintf_s(json, sizeof(json),
              "{\"state\":\"%s\",\"reason\":\"%s\",\"error\":%lu,\"pid\":%lu,"
              "\"guardianPid\":%lu,\"guardianCreated\":%llu,"
              "\"supervisorThreadId\":%lu,"
              "\"forcedStopReason\":\"%s\",\"jobTerminateError\":%lu,\"blockError\":%lu,"
              "\"filterCount\":%u,\"componentImages\":%u,\"coworkStopError\":%lu,"
              "\"verifiedImages\":%u,\"componentCapacity\":%u,\"componentGrowths\":%u,"
              "\"jobMembers\":%lu,\"jobPeak\":%lu,\"jobGrowths\":%lu,\"jobListRetries\":%lu,"
              "\"firstComponentStage\":\"%s\",\"firstComponentError\":%lu,"
              "\"componentScanMs\":%llu,\"verifyRulesMs\":%llu,\"blockTransactionMs\":%llu,"
              "\"recordMs\":%llu,\"installMs\":%llu,\"readbackMs\":%llu,\"cleanupRulesMs\":%llu,"
              "\"proxyExit\":\"%s\",\"tunIndex\":%lu,"
              "\"expectedProxyIPv4\":\"%s\",\"v2rayNHTTPPort\":%u,"
              "\"blockedAt\":\"%s\",\"blockedFilterId\":\"%llu\","
              "\"blockDirection\":\"%s\","
              "\"blockedProtocol\":%u,\"blockedRemotePort\":%u,"
              "\"blockedRemoteAddress\":\"%s\","
              "\"exitState\":\"%s\",\"exitFailures\":%u,\"exitFailureLimit\":%u,"
              "\"exitStopCause\":\"%s\",\"lastExitSuccessAt\":\"%s\","
              "\"unexpectedPeerPid\":%lu,\"unexpectedPeerFamily\":%u,"
              "\"unexpectedPeerPort\":%u,\"jobQueryRetries\":%lu,"
              "\"updatedAt\":\"%04u-%02u-%02uT%02u:%"
              "02u:%02uZ\",\"dns\":\"%s\",\"udp\":\"%s\","
              "\"ipv6\":\"%s\"}\n",
              state, reason, error_code, child_pid, GetCurrentProcessId(),
              creation(GetCurrentProcess()), GetCurrentThreadId(),
              health.forced_stop ? health.forced_stop : "", health.terminate_error, block_error,
              installed + dns_guard.count,
              component_count, cowork_stop_error, verified_count, component_capacity, component_growths,
              members, peak, growths, retries, metrics.phase ? metrics.phase : "", metrics.error,
              metrics.scan_ms, metrics.verify_ms, metrics.block_ms, metrics.record_ms,
              metrics.install_ms, metrics.readback_ms, metrics.cleanup_ms,
              observed_exit, tun_index, expected_exit, proxy_port, blocked_at, blocked_filter,
              block_direction, blocked_protocol, blocked_remote_port,
              blocked_remote[0] ? blocked_remote : "unknown",
              exit_state(health), health.failures, EXIT_FAILURE_LIMIT,
              exit_stop_cause(health.fault), last_success,
              unexpected_peer.pid, unexpected_peer.family, unexpected_peer.remote_port,
              SessionJobQueryRetries(), now.wYear,
              now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
              system_dns_enabled ? (dns_guard.count ? "system_blocked" : "restored") : "not_verified",
              !strcmp(state, "monitoring") ? "blocked" : "not_verified",
              !strcmp(state, "monitoring") ? "blocked" : "not_verified");
    if (write_file(L"status.tmp", json)) {
        wchar_t from[1200], to[1200];
        path_for(from, 1200, L"status.tmp");
        path_for(to, 1200, L"status.json");
        MoveFileExW(from, to,
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
}
static ULONGLONG creation(HANDLE process) {
    FILETIME c, e, k, u;
    ULARGE_INTEGER value;
    if (!GetProcessTimes(process, &c, &e, &k, &u))
        return 0;
    value.LowPart = c.dwLowDateTime;
    value.HighPart = c.dwHighDateTime;
    return value.QuadPart;
}
static BOOL same_image(HANDLE process, const wchar_t *expected) {
    wchar_t text[1024];
    DWORD length = 1024;
    return QueryFullProcessImageNameW(process, 0, text, &length) &&
           !_wcsicmp(text, expected);
}
static BOOL parse_proxy_port(const wchar_t *text, unsigned *port) {
    size_t length = wcslen(text);
    if (!length || length > 5 || wcsspn(text, L"0123456789") != length)
        return FALSE;
    unsigned parsed = (unsigned)wcstoul(text, NULL, 10);
    if (parsed < 1024 || parsed > 65535)
        return FALSE;
    *port = parsed;
    return TRUE;
}
static BOOL read_request(const wchar_t *folder, BOOL require_image) {
    DWORD length = GetFullPathNameW(folder, 1024, directory, NULL);
    if (!length || length >= 1024 || wcschr(directory, L'"') ||
        directory[1] != L':' || directory[2] != L'\\')
        return FALSE;
    wchar_t ancestor[1024];
    wcscpy_s(ancestor, 1024, directory);
    for (;;) {
        DWORD flags = GetFileAttributesW(ancestor);
        if (flags == INVALID_FILE_ATTRIBUTES ||
            (flags & FILE_ATTRIBUTE_REPARSE_POINT))
            return FALSE;
        wchar_t *slash = wcsrchr(ancestor, L'\\');
        if (!slash || slash <= ancestor + 2)
            break;
        *slash = 0;
    }
    DWORD attr = GetFileAttributesW(directory);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY) ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT))
        return FALSE;
    wchar_t path[1200];
    path_for(path, 1200, L"request.txt");
    FILE *file = NULL;
    if (_wfopen_s(&file, path, L"rt, ccs=UTF-8") || !file)
        return FALSE;
    wchar_t lines[8][1024] = {{0}};
    BOOL ok = TRUE;
    for (int i = 0; i < 8; ++i) {
        if (!fgetws(lines[i], 1024, file)) {
            ok = FALSE;
            break;
        }
        lines[i][wcscspn(lines[i], L"\r\n")] = 0;
    }
    BOOL takeover_local_proxy = !wcscmp(lines[0], L"PH8");
    if (ok) {
        wchar_t *end = NULL;
        dedicated_proxy = !wcscmp(lines[0], L"PH6");
        BOOL isolated_local_proxy = !wcscmp(lines[0], L"PH7");
        isolated = dedicated_proxy || isolated_local_proxy;
        system_dns_enabled = isolated || takeover_local_proxy ||
                             !wcscmp(lines[0], L"PH4") || !wcscmp(lines[0], L"PH5");
        require_tun = isolated_local_proxy || takeover_local_proxy ||
                      !wcscmp(lines[0], L"PH3") || !wcscmp(lines[0], L"PH4");
        BOOL pinned = system_dns_enabled || require_tun || !wcscmp(lines[0], L"PH2");
        const wchar_t *leaf = wcsrchr(directory, L'\\');
        ok = leaf && !_wcsicmp(leaf + 1, lines[1]) &&
             (pinned || !wcscmp(lines[0], L"PH1")) &&
             UuidFromStringW((RPC_WSTR)lines[1], &session_id) == RPC_S_OK;
        parent_pid = wcstoul(lines[2], &end, 10);
        ok = ok && end && !*end && parent_pid;
        parent_created = _wcstoui64(lines[3], &end, 10);
        ok = ok && end && !*end && parent_created;
        ok = ok && parse_proxy_port(lines[4], &proxy_port);
        if (wcslen(lines[5]) >= _countof(mode))
            ok = FALSE;
        else
            wcscpy_s(mode, 32, lines[5]);
        image_count = (unsigned)wcstoul(lines[6], &end, 10);
        ok = ok && end && !*end && image_count > 0 && image_count <= MAX_IMAGES;
        if (pinned) {
            char binding[96], canonical[96];
#ifdef PH_CLAUDE_TAKEOVER
            current_user = !wcscmp(mode, L"claude-restart");
#endif
            desktop_client = current_user || !wcscmp(mode, L"client-user");
            ok = ok && (desktop_client || !wcscmp(mode, L"chrome-user")) && image_count == 1 &&
                 WideCharToMultiByte(CP_UTF8, 0, lines[7], -1, binding,
                                     sizeof(binding), NULL, NULL) &&
                 sscanf_s(binding, "%15s %lu %llu", expected_exit,
                          (unsigned)sizeof(expected_exit), &expected_proxy_pid,
                          &expected_proxy_created) == 3 &&
                 expected_proxy_pid && expected_proxy_created &&
                 ipv4_public(expected_exit);
            if (takeover_local_proxy && !current_user)
                ok = FALSE;
            if (ok) {
                sprintf_s(canonical, sizeof(canonical), "%s %lu %llu",
                          expected_exit, expected_proxy_pid,
                          expected_proxy_created);
                ok = !strcmp(binding, canonical);
            }
        } else {
            ok = ok && !wcscmp(lines[7], L"END");
        }
    }
    for (unsigned i = 0; ok && i < image_count; ++i) {
        if (!fgetws(images[i], 1024, file)) {
            ok = FALSE;
            break;
        }
        images[i][wcscspn(images[i], L"\r\n")] = 0;
        if (wcschr(images[i], L'"') ||
            (require_image &&
#ifdef PH_CLAUDE_MSIX_DESKTOP
             !desktop_client &&
#endif
             GetFileAttributesW(images[i]) == INVALID_FILE_ATTRIBUTES))
            ok = FALSE;
    }
    wchar_t extra[4];
    if (ok && fgetws(extra, 4, file))
        ok = FALSE;
    fclose(file);
#ifdef PH_CLAUDE_MSIX
    claude_msix = desktop_client && ClaudeMSIXPackage(images[0], claude_package);
    if (claude_msix && require_image)
        ok = ok && ClaudeMSIXInstalledImage(images[0], claude_package);
#ifdef PH_CLAUDE_MSIX_DESKTOP
    if (desktop_client)
        ok = ok && claude_msix && (isolated ? !current_user :
                                   takeover_local_proxy ||
                                   (!require_image && !wcscmp(lines[0], L"PH4")));
#endif
#endif
    if (isolated && wcscmp(mode, L"client-user"))
        ok = FALSE;
    user_identity = desktop_client || !wcscmp(mode, L"chrome-user") ||
                    !wcscmp(mode, L"edge-user") ||
                    !wcscmp(mode, L"fixture-user");
    lab = !wcscmp(mode, L"fixture") || !wcscmp(mode, L"fixture-user");
    if (wcscmp(mode, L"chrome") && wcscmp(mode, L"codex") && !lab &&
        !user_identity)
        ok = FALSE;
    if (require_image && !expected_exit[0] && !lab && user_identity)
        ok = FALSE; // Old identity records remain inspectable and recoverable.
    if (!wcscmp(lines[0], L"PH5")) {
        wchar_t cwd[MAX_PATH], marker[32];
        ok = ok && GetCurrentDirectoryW(MAX_PATH, cwd) &&
             !_wcsicmp(cwd, L"C:\\P0Lab") &&
             GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", marker, 32) &&
             !wcscmp(marker, L"offline-lab");
    }
    if (lab || (require_image && !user_identity)) {
        wchar_t cwd[1024], marker[32];
        ok = ok && GetCurrentDirectoryW(1024, cwd) &&
             !_wcsicmp(cwd, L"C:\\P0Lab") &&
             GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", marker, 32) &&
             !wcscmp(marker, L"offline-lab");
        for (unsigned i = 0; lab && i < image_count && i < MAX_IMAGES; ++i)
            if (_wcsnicmp(images[i], L"C:\\P0Lab\\", 9))
                ok = FALSE;
    }
    return ok;
}
static GUID key_for(unsigned image, unsigned rule) {
    GUID key = session_id;
    key.Data1 ^= 0x50480000u + image * 16u + rule;
    return key;
}
static GUID image_rule_key(unsigned slot, unsigned rule) {
    // Slot MAX_IMAGES has always belonged to the proxy owner. Keep existing
    // image keys below it unchanged so older journals remain recoverable.
    return key_for(slot + (slot >= MAX_IMAGES), rule);
}
static unsigned rule_limit(void) {
    return isolated ? MAX_SESSION_RULES : 8;
}
static BOOL equal_condition(const FWPM_FILTER_CONDITION0 *a,
                            const FWPM_FILTER_CONDITION0 *b) {
    if (!IsEqualGUID(&a->fieldKey, &b->fieldKey) ||
        a->matchType != b->matchType ||
        a->conditionValue.type != b->conditionValue.type)
        return FALSE;
    if (a->conditionValue.type == FWP_UINT32)
        return a->conditionValue.uint32 == b->conditionValue.uint32;
    if (a->conditionValue.type == FWP_UINT16)
        return a->conditionValue.uint16 == b->conditionValue.uint16;
    if (a->conditionValue.type == FWP_UINT8)
        return a->conditionValue.uint8 == b->conditionValue.uint8;
    if (a->conditionValue.type == FWP_BYTE_ARRAY16_TYPE) {
        FWP_BYTE_ARRAY16 *x = a->conditionValue.byteArray16,
                         *y = b->conditionValue.byteArray16;
        return x && y && !memcmp(x->byteArray16, y->byteArray16, 16);
    }
    if (a->conditionValue.type == FWP_BYTE_BLOB_TYPE ||
        a->conditionValue.type == FWP_SECURITY_DESCRIPTOR_TYPE) {
        FWP_BYTE_BLOB *x = a->conditionValue.byteBlob,
                      *y = b->conditionValue.byteBlob;
        return x && x->data && x->size == y->size &&
               !memcmp(x->data, y->data, x->size);
    }
    return FALSE;
}
static FWP_BYTE_BLOB *filter_app_id(unsigned slot) {
    if (slot < image_count)
        return app_ids[slot];
    unsigned index = slot - image_count;
    return index < component_count ? components[index].app_id : NULL;
}
static void make_filter(unsigned image, unsigned rule, FWPM_FILTER0 *filter,
                        FWPM_FILTER_CONDITION0 conditions[MAX_CONDITIONS]) {
    ZeroMemory(filter, sizeof(*filter));
    ZeroMemory(conditions, MAX_CONDITIONS * sizeof(*conditions));
    filter->filterKey = image_rule_key(image, rule);
    filter->subLayerKey = session_id;
    filter->layerKey = (rule == 3 || rule == 5 || rule == 7)
                           ? FWPM_LAYER_ALE_AUTH_CONNECT_V6
                           : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    if (rule == 4 || rule == 8)
        filter->layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    if (rule == 5 || rule == 9)
        filter->layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    filter->displayData.name = (wchar_t *)owner;
    filter->flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter->action.type = FWP_ACTION_BLOCK;
    filter->weight.type = FWP_UINT8;
    filter->weight.uint8 = 15;
    filter->providerData.data = (BYTE *)&session_id;
    filter->providerData.size = sizeof(session_id);
    filter->filterCondition = conditions;
    unsigned count = 1;
    conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    conditions[0].matchType = FWP_MATCH_EQUAL;
    conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conditions[0].conditionValue.byteBlob = filter_app_id(image);
    if (user_identity && !current_user) {
        conditions[0].fieldKey = FWPM_CONDITION_ALE_USER_ID;
        conditions[0].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        conditions[0].conditionValue.sd = &account_security;
    }
    if ((rule == 0 || rule == 4) &&
        !(rule == 4 && user_identity && !current_user)) {
        conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[count].conditionValue.type = FWP_UINT32;
        conditions[count].conditionValue.uint32 = 0x7f000001;
        ++count;
    }
    if (rule == 1) {
        conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[count].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[count].conditionValue.type = FWP_UINT8;
        conditions[count].conditionValue.uint8 = 6;
        ++count;
    }
    if (rule == 2) {
        conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[count].conditionValue.type = FWP_UINT16;
        conditions[count].conditionValue.uint16 = (UINT16)proxy_port;
        ++count;
        // Loopback targets are local preview servers or MCP bridges. They
        // never leave the host, so requiring the proxy port here only broke
        // the client's own local preview.
        if (!isolated) {
            conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
            conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            conditions[count].conditionValue.type = FWP_UINT32;
            conditions[count].conditionValue.uint32 = 0x7f000001;
            ++count;
        }
    }
    if (rule == 3 && !isolated) {
        // localhost may resolve to ::1 first; block every other IPv6 target.
        conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[count].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        conditions[count].conditionValue.byteArray16 = &loopback_v6;
        ++count;
        conditions[count].matchType = FWP_MATCH_NOT_EQUAL;
        conditions[count].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[count].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        conditions[count].conditionValue.byteArray16 = &mapped_loopback_v6;
        ++count;
    }
    filter->numFilterConditions = count;
    if (current_user && (image < image_count || image - image_count != cowork_index)) {
        // Match both the installed image and the Windows user's SID. Inbound
        // connections from outside loopback are blocked; the client's local
        // bridge (Code mode, MCP helpers) may still accept 127.0.0.1 clients.
        FWPM_FILTER_CONDITION0 *scope = &conditions[filter->numFilterConditions++];
        scope->fieldKey = FWPM_CONDITION_ALE_USER_ID;
        scope->matchType = FWP_MATCH_EQUAL;
        scope->conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        scope->conditionValue.sd = &account_security;
    }
}
static BOOL owned(const FWPM_FILTER0 *actual, unsigned image, unsigned rule) {
    FWPM_FILTER0 expected;
    FWPM_FILTER_CONDITION0 conditions[MAX_CONDITIONS];
    make_filter(image, rule, &expected, conditions);
    if (!IsEqualGUID(&actual->filterKey, &expected.filterKey) ||
        !IsEqualGUID(&actual->layerKey, &expected.layerKey) ||
        !IsEqualGUID(&actual->subLayerKey, &session_id) ||
        (actual->flags & ~FWPM_FILTER_FLAG_INDEXED) != expected.flags ||
        actual->action.type != FWP_ACTION_BLOCK ||
        actual->weight.type != FWP_UINT8 || actual->weight.uint8 != 15 ||
        !actual->displayData.name || wcscmp(actual->displayData.name, owner) ||
        actual->providerData.size != sizeof(session_id) ||
        !actual->providerData.data ||
        memcmp(actual->providerData.data, &session_id, sizeof(session_id)) ||
        actual->numFilterConditions != expected.numFilterConditions ||
        !actual->filterCondition)
        return FALSE;
    for (unsigned i = 0; i < expected.numFilterConditions; ++i) {
        BOOL found = FALSE;
        for (unsigned j = 0; j < actual->numFilterConditions; ++j)
            if (equal_condition(&conditions[i], &actual->filterCondition[j]))
                found = TRUE;
        if (!found)
            return FALSE;
    }
    return TRUE;
}
static void proxy_filter(unsigned index, FWPM_FILTER0 *f,
                         FWPM_FILTER_CONDITION0 c[3]) {
    ZeroMemory(f, sizeof(*f));
    ZeroMemory(c, 3 * sizeof(*c));
    f->filterKey = key_for(MAX_IMAGES, index);
    f->subLayerKey = session_id;
    const GUID *layers[4] = {&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                             &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                             &FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                             &FWPM_LAYER_ALE_AUTH_LISTEN_V6};
    f->layerKey = *layers[index / 2];
    f->displayData.name = (wchar_t *)owner;
    f->flags = FWPM_FILTER_FLAG_PERSISTENT;
    f->action.type = FWP_ACTION_BLOCK;
    f->weight.type = FWP_UINT8;
    f->weight.uint8 = 15;
    f->providerData.data = (BYTE *)&session_id;
    f->providerData.size = sizeof(session_id);
    f->numFilterConditions = index < 4 ? 3 : 2;
    f->filterCondition = c;
    c[0].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_UINT16;
    c[0].conditionValue.uint16 = (UINT16)proxy_port;
    c[1].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_UINT8;
    c[1].conditionValue.uint8 = 6;
    unsigned principal = index < 4 ? 2 : 1;
    c[principal].matchType = FWP_MATCH_NOT_EQUAL;
    c[principal].fieldKey =
        index % 2 ? FWPM_CONDITION_ALE_USER_ID : FWPM_CONDITION_ALE_APP_ID;
    c[principal].conditionValue.type =
        index % 2 ? FWP_SECURITY_DESCRIPTOR_TYPE : FWP_BYTE_BLOB_TYPE;
    if (index % 2)
        c[principal].conditionValue.sd = &proxy_security;
    else
        c[principal].conditionValue.byteBlob = proxy_app;
}
static BOOL proxy_filter_owned(unsigned index, FWPM_FILTER0 *actual) {
    FWPM_FILTER0 expected;
    FWPM_FILTER_CONDITION0 c[3];
    proxy_filter(index, &expected, c);
    if (!IsEqualGUID(&actual->filterKey, &expected.filterKey) ||
        !IsEqualGUID(&actual->layerKey, &expected.layerKey) ||
        !IsEqualGUID(&actual->subLayerKey, &session_id) ||
        (actual->flags & ~FWPM_FILTER_FLAG_INDEXED) != expected.flags ||
        actual->action.type != FWP_ACTION_BLOCK ||
        actual->weight.type != FWP_UINT8 || actual->weight.uint8 != 15 ||
        !actual->displayData.name || wcscmp(actual->displayData.name, owner) ||
        actual->providerData.size != sizeof(session_id) ||
        !actual->providerData.data ||
        memcmp(actual->providerData.data, &session_id, sizeof(session_id)) ||
        actual->numFilterConditions != expected.numFilterConditions ||
        !actual->filterCondition)
        return FALSE;
    for (unsigned i = 0; i < expected.numFilterConditions; ++i) {
        BOOL found = FALSE;
        for (unsigned n = 0; n < expected.numFilterConditions; ++n)
            if (equal_condition(&c[i], &actual->filterCondition[n]))
                found = TRUE;
        if (!found)
            return FALSE;
    }
    return TRUE;
}
static DWORD install(BOOL block_all) {
    DWORD e = FwpmTransactionBegin0(engine, 0);
    if (e)
        return e;
    if (!block_all) {
        FWPM_SUBLAYER0 layer = {0};
        layer.subLayerKey = session_id;
        layer.displayData.name = (wchar_t *)owner;
        layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        layer.weight = 0xfff0;
        e = FwpmSubLayerAdd0(engine, &layer, NULL);
    }
    unsigned start = block_all ? BASE_RULES : 0;
    unsigned end = block_all ? rule_limit() : BASE_RULES;
    for (unsigned i = 0; !e && i < image_count; ++i)
        for (unsigned r = start; !e && r < end; ++r) {
            FWPM_FILTER0 f;
            FWPM_FILTER_CONDITION0 c[MAX_CONDITIONS];
            make_filter(i, r, &f, c);
            e = FwpmFilterAdd0(engine, &f, NULL, &rule_ids(i)[r]);
        }
    for (unsigned i = 0; !e && user_identity && !block_all && i < 8; ++i) {
        FWPM_FILTER0 f;
        FWPM_FILTER_CONDITION0 c[3];
        proxy_filter(i, &f, c);
        e = FwpmFilterAdd0(engine, &f, NULL, NULL);
    }
    if (!e)
        e = FwpmTransactionCommit0(engine);
    if (e)
        FwpmTransactionAbort0(engine);
    else {
        installed += image_count * (end - start);
        if (user_identity && !block_all)
            installed += 8;
        emergency = block_all;
    }
    return e;
}
// Persist the covered component images inside the session directory so a
// later recovery pass can rebuild the same app IDs and remove or verify
// exactly the filters this session installed, even after a crash.
// Cache the serialized prefix. A failed installation may reuse the last
// slot, so only publish its new prefix length after the WFP commit.
static DWORD record_components(DWORD *new_length) {
    wchar_t path[1200], temp[1200];
    path_for(path, ARRAYSIZE(path), L"component-rules.txt");
    path_for(temp, ARRAYSIZE(temp), L"component-rules.tmp");
    DWORD used = journal_length;
    for (unsigned i = used ? component_count - 1 : 0; i < component_count; ++i) {
        const wchar_t *line = i == cowork_index ? L"@cowork" : components[i].path;
        if (!*line || wcspbrk(line, L"\r\n"))
            return ERROR_INVALID_DATA;
        if (journal_capacity - used < 4096) {
            DWORD size = journal_capacity ? journal_capacity * 2 : 4096;
            if (size <= journal_capacity || size > COMPONENT_MEMORY_BUDGET)
                return ERROR_NOT_ENOUGH_MEMORY;
            char *bytes = realloc(journal_bytes, size);
            if (!bytes)
                return ERROR_OUTOFMEMORY;
            journal_bytes = bytes;
            journal_capacity = size;
        }
        if (!used) {
            memcpy(journal_bytes, "\xef\xbb\xbf", 3);
            used = 3;
        }
        int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, line, -1,
                                         journal_bytes + used, 4093, NULL, NULL);
        if (!length)
            return GetLastError();
        used += (DWORD)length - 1;
        journal_bytes[used++] = '\r';
        journal_bytes[used++] = '\n';
    }
    HANDLE file = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    DWORD written = 0, error = 0;
    if (!WriteFile(file, journal_bytes, used, &written, NULL) || !FlushFileBuffers(file))
        error = GetLastError();
    else if (written != used)
        error = ERROR_WRITE_FAULT;
    if (!CloseHandle(file) && !error)
        error = GetLastError();
    if (!error && !MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = GetLastError();
    if (error)
        DeleteFileW(temp);
    else
        *new_length = used;
    return error;
}

// Only for retired images in the recovery journal. A package update can
// remove the entire version directory. Derive the expected device path
// independently of the filter; owned() still compares the exact blob.
static DWORD retired_component_id(const wchar_t *path, FWP_BYTE_BLOB **out) {
    if (!((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\' || !path[3] ||
        wcspbrk(path + 2, L":/*?\"<>|") || wcsstr(path, L"\\\\") ||
        wcsstr(path, L"\\.\\") || wcsstr(path, L"\\..\\"))
        return ERROR_INVALID_NAME;
    wchar_t drive[] = {path[0], L':', 0}, device[1024];
    if (!QueryDosDeviceW(drive, device, ARRAYSIZE(device)))
        return GetLastError();
    const wchar_t prefix[] = L"\\Device\\HarddiskVolume";
    if (_wcsnicmp(device, prefix, ARRAYSIZE(prefix) - 1))
        return ERROR_INVALID_DRIVE;
    size_t length = wcslen(device) + wcslen(path + 2);
    UINT32 bytes = (UINT32)((length + 1) * sizeof(wchar_t));
    FWP_BYTE_BLOB *id = LocalAlloc(LPTR, sizeof(*id) + bytes);
    if (!id)
        return ERROR_OUTOFMEMORY;
    id->size = bytes;
    id->data = (BYTE *)(id + 1);
    wchar_t *native = (wchar_t *)id->data;
    wcscpy_s(native, length + 1, device);
    wcscat_s(native, length + 1, path + 2);
    if (CharLowerBuffW(native, (DWORD)length) != length) {
        LocalFree(id);
        return ERROR_INVALID_DATA;
    }
    *out = id;
    return 0;
}
static DWORD load_components(void) {
    wchar_t path[1200];
    path_for(path, 1200, L"component-rules.txt");
    FILE *file = NULL;
    if (_wfopen_s(&file, path, L"rt, ccs=UTF-8") || !file)
        return GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES &&
                       GetLastError() == ERROR_FILE_NOT_FOUND
                   ? 0
                   : ERROR_INVALID_DATA;
    DWORD error = 0;
    wchar_t line[1026];
    while (!error && fgetws(line, ARRAYSIZE(line), file)) {
        if (!wcschr(line, L'\n') || wcscspn(line, L"\r\n") >= 1024) {
            error = ERROR_INVALID_DATA;
            break;
        }
        line[wcscspn(line, L"\r\n")] = 0;
        if (!line[0]) {
            error = ERROR_INVALID_DATA;
            break;
        }
#ifdef PH_CLAUDE_TAKEOVER
        if (!wcscmp(line, L"@cowork")) {
            if (!current_user || component_count || !cowork_image(images[0], cowork_path)) {
                error = ERROR_INVALID_DATA;
                break;
            }
            cowork_index = 0;
            wcscpy_s(line, ARRAYSIZE(line), cowork_path);
        }
#endif
        if (find_component(line) != UINT_MAX) {
            error = ERROR_INVALID_DATA;
            break;
        }
        error = reserve_component();
        if (error)
            break;
        COMPONENT *entry = &components[component_count];
        wcscpy_s(entry->path, ARRAYSIZE(entry->path), line);
        error = FwpmGetAppIdFromFileName0(entry->path, &entry->app_id);
        if (current_user && (error == ERROR_PATH_NOT_FOUND || error == ERROR_FILE_NOT_FOUND)) {
            error = retired_component_id(entry->path, &entry->app_id);
            entry->reconstructed = !error;
        }
        if (!error) {
            index_component(component_count);
            ++component_count;
        }
    }
    if (!error && ferror(file))
        error = ERROR_READ_FAULT;
    if (!error && !component_count)
        error = ERROR_INVALID_DATA;
    fclose(file);
    return error;
}
// Check inferred identities before removing even the DNS guard. The
// deletion transaction checks ownership again, including the user SID.
static DWORD verify_retired_components(void) {
    for (unsigned i = 0; i < component_count; ++i) {
        if (!components[i].reconstructed)
            continue;
        unsigned slot = image_count + i;
        for (unsigned r = 0; r < rule_limit(); ++r) {
            GUID key = image_rule_key(slot, r);
            FWPM_FILTER0 *filter = NULL;
            DWORD error = FwpmFilterGetByKey0(engine, &key, &filter);
            if (error == FWP_E_FILTER_NOT_FOUND)
                continue;
            if (error)
                return error;
            BOOL match = owned(filter, slot, r);
            FwpmFreeMemory0((void **)&filter);
            if (!match)
                return ERROR_INVALID_OWNER;
        }
    }
    return 0;
}
static DWORD install_component_slot(unsigned index, unsigned start, unsigned end) {
    DWORD e = FwpmTransactionBegin0(engine, 0);
    if (e)
        return e;
    unsigned slot = image_count + index;
    for (unsigned r = start; !e && r < end; ++r) {
        FWPM_FILTER0 f;
        FWPM_FILTER_CONDITION0 c[MAX_CONDITIONS];
        make_filter(slot, r, &f, c);
        e = FwpmFilterAdd0(engine, &f, NULL,
                           &rule_ids(slot)[r]);
    }
    if (!e)
        e = FwpmTransactionCommit0(engine);
    if (e)
        FwpmTransactionAbort0(engine);
    else
        installed += end - start;
    return e;
}
// Give one newly discovered component image the full session rule set:
// non-loopback IPv4 blocked, non-TCP IPv4 blocked, TCP limited to the
// proxy port on loopback, non-loopback IPv6 blocked on connect and on
// receive-accept. This is the same set the root image gets from
// install(FALSE), so a child cannot fall back to a direct IPv4 route, a
// direct IPv6 route (including IPv4-mapped, NAT64, 6to4 or Teredo
// destinations, which are all non-loopback IPv6 remote addresses), or a
// Happy Eyeballs IPv6 attempt: the IPv6 attempt is blocked and only the
// IPv4 path to the local proxy can succeed.
static DWORD add_component(const wchar_t *path, BOOL block_all) {
    if (find_component(path) != UINT_MAX)
        return 0;
    DWORD error = reserve_component();
    if (error)
        return component_error_at("path_capacity", error);
    unsigned index = component_count;
    COMPONENT *entry = &components[index];
    if (wcslen(path) >= ARRAYSIZE(entry->path))
        return component_error_at("image_path", ERROR_FILENAME_EXCED_RANGE);
    wcscpy_s(entry->path, ARRAYSIZE(entry->path), path);
    error = FwpmGetAppIdFromFileName0(entry->path, &entry->app_id);
    if (error)
        return component_error_at("app_id", error);
    ++component_count;
    DWORD new_length = 0;
    ULONGLONG started = GetTickCount64();
    error = record_components(&new_length);
    metrics.record_ms = GetTickCount64() - started;
    if (!error) {
        started = GetTickCount64();
        error = install_component_slot(index, 0, block_all ? rule_limit() : BASE_RULES);
        metrics.install_ms = GetTickCount64() - started;
#ifdef PH_CLAUDE_TAKEOVER
        if (error && current_user) {
            AcquireSRWLockExclusive(&exit_lock);
            if (armed_job)
                force_stop_locked(block_all ? "component_block_unconfirmed" : "policy_changed");
            ReleaseSRWLockExclusive(&exit_lock);
        }
#endif
    }
    if (error) {
        --component_count;
        FwpmFreeMemory0((void **)&entry->app_id);
        ZeroMemory(entry, sizeof(*entry));
        return component_error_at(new_length ? "rule_install" : "journal_write", error);
    }
    journal_length = new_length;
    index_component(index);
    return 0;
}
#ifdef PH_CLAUDE_TAKEOVER
static DWORD verify_component(unsigned index, unsigned end) {
    unsigned slot = image_count + index;
    for (unsigned r = 0; r < end; ++r) {
        GUID key = image_rule_key(slot, r);
        FWPM_FILTER0 *filter = NULL;
        DWORD error = FwpmFilterGetByKey0(engine, &key, &filter);
        if (error)
            return error;
        BOOL valid = owned(filter, slot, r) && filter->filterId == rule_ids(slot)[r];
        FwpmFreeMemory0((void **)&filter);
        if (!valid)
            return ERROR_INVALID_OWNER;
    }
    if (!components[index].verified) {
        components[index].verified = TRUE;
        ++verified_count;
    }
    return 0;
}
static DWORD cover_child(const wchar_t *image, BOOL *added) {
    unsigned index = find_component(image);
    *added = FALSE;
    if (index == UINT_MAX) {
        index = component_count;
        DWORD error = add_component(image, emergency);
        if (error)
            return error;
        *added = TRUE;
    }
    if (components[index].verified)
        return 0;
    // Keep the installed slot on a failed readback. A later scan must
    // verify it again, even if the same image is already in the index.
    ULONGLONG start = GetTickCount64();
    DWORD result = verify_component(index, emergency ? rule_limit() : BASE_RULES);
    metrics.readback_ms = GetTickCount64() - start;
    if (result)
        force_takeover_stop(emergency ? "component_block_unconfirmed" : "policy_changed");
    return component_error_at("rule_readback", result);
}

static DWORD cowork_report(const char *phase, COWORK_STATUS state, DWORD error) {
    static unsigned attempts;
    static DWORD last_running_pid;
    if (state.running_pid)
        last_running_pid = state.running_pid;
    char data[512];
    sprintf_s(data, sizeof(data),
              "{\"phase\":\"%s\",\"serviceState\":%lu,\"pid\":%lu,\"lastRunningPid\":%lu,"
              "\"identity\":\"%s\",\"processError\":%lu,\"stopSent\":%s,"
              "\"runtimeType\":%lu,\"check\":\"%s\",\"error\":%lu}\n",
              phase, state.state, state.pid, last_running_pid,
              state.identity ? state.identity : "", state.process_error, state.stop_sent ? "true" : "false",
              state.runtime_type, state.check ? state.check : "", error);
    if (!strcmp(phase, "stop"))
        write_file(attempts++ ? L"cowork-stop-retry.json" : L"cowork-stop.json", data);
    write_file(L"cowork-service.json", data);
    return error;
}

static DWORD cowork_finish(BOOL stop) {
    COWORK_STATUS state = {0};
    if (!cowork_image(images[0], cowork_path))
        return cowork_report("stop", state, ERROR_INVALID_NAME);
    DWORD error = cowork_service(cowork_path, stop, &state);
    if (!error && state.state && state.state != SERVICE_STOPPED) {
        state.check = "still_running";
        error = ERROR_BUSY;
    }
    if (!error) {
        ULONGLONG deadline = GetTickCount64() + (stop ? 2000 : 0);
        while (((error = cowork_residual(cowork_path)) == ERROR_BUSY || error == ERROR_ACCESS_DENIED) &&
               GetTickCount64() < deadline)
            Sleep(100);
        if (error)
            state.check = "residual_process";
    }
    return cowork_report(stop ? "stop" : "verify_exit", state, error);
}

static BOOL takeover_empty(void) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    return takeover.job && QueryInformationJobObject(takeover.job,
               JobObjectBasicAccountingInformation, &info, sizeof(info), NULL) &&
           !info.ActiveProcesses;
}

#endif
#ifdef PH_CLAUDE_TAKEOVER
// Keep a burst of new images from delaying a terminal exit alarm. During
// holding we must still cover new images under the emergency rules.
static BOOL cancel_scan(void) {
    static ULONGLONG next_stop_check;
    if (exit_alarm && WaitForSingleObject(exit_alarm, 0) == WAIT_OBJECT_0 &&
        (!emergency || exit_snapshot().forced_stop))
        return TRUE;
    ULONGLONG now = GetTickCount64();
    if (now < next_stop_check)
        return FALSE;
    next_stop_check = now + 50;
    return stop_requested();
}
#endif
static DWORD scan_components(void) {
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user && takeover.job) {
        ULONGLONG start = GetTickCount64();
        takeover.scan_cancelled = cancel_scan;
        DWORD error = ClaudeTakeoverScan(&takeover, directory, cover_child);
        // Failed readbacks also need a retry after the process has exited.
        for (unsigned i = 0; !error && verified_count < component_count && i < component_count; ++i)
            if (!components[i].verified)
                error = component_error_at("rule_readback", verify_component(i, emergency ? rule_limit() : BASE_RULES));
        metrics.scan_ms = GetTickCount64() - start;
        if (error == ERROR_CANCELLED)
            return error;
        return component_error_at(takeover.failure_stage ? takeover.failure_stage : "component_scan", error);
    }
#endif
    return 0;
}
static const char *coverage_failure(DWORD error) {
    return error == ERROR_NOT_ENOUGH_MEMORY || error == ERROR_OUTOFMEMORY
               ? "component_limit_reached" : "component_coverage_failed";
}
static DWORD delete_owned(void) {
    DWORD e = FwpmTransactionBegin0(engine, 0);
    if (e)
        return e;
    unsigned count = 0;
    for (unsigned i = 0; !e && i < image_count; ++i)
        for (unsigned r = 0; !e && r < rule_limit(); ++r) {
            GUID key = image_rule_key(i, r);
            FWPM_FILTER0 *f = NULL;
            e = FwpmFilterGetByKey0(engine, &key, &f);
            if (e == FWP_E_FILTER_NOT_FOUND) {
                e = 0;
                continue;
            }
            if (!e) {
                if (!owned(f, i, r))
                    e = ERROR_INVALID_OWNER;
                FwpmFreeMemory0((void **)&f);
                if (!e) {
                    e = FwpmFilterDeleteByKey0(engine, &key);
                    ++count;
                }
            }
        }
    for (unsigned i = 0; !e && i < component_count; ++i) {
        unsigned slot = image_count + i;
        for (unsigned r = 0; !e && r < rule_limit(); ++r) {
            GUID key = image_rule_key(slot, r);
            FWPM_FILTER0 *f = NULL;
            e = FwpmFilterGetByKey0(engine, &key, &f);
            if (e == FWP_E_FILTER_NOT_FOUND) {
                e = 0;
                continue;
            }
            if (!e) {
                if (!owned(f, slot, r))
                    e = ERROR_INVALID_OWNER;
                FwpmFreeMemory0((void **)&f);
                if (!e)
                    e = FwpmFilterDeleteByKey0(engine, &key);
            }
        }
    }
    for (unsigned i = 0; !e && user_identity && i < 8; ++i) {
        GUID key = key_for(MAX_IMAGES, i);
        FWPM_FILTER0 *f = NULL;
        e = FwpmFilterGetByKey0(engine, &key, &f);
        if (e == FWP_E_FILTER_NOT_FOUND) {
            e = 0;
            continue;
        }
        if (!e) {
            if (!proxy_filter_owned(i, f))
                e = ERROR_INVALID_OWNER;
            FwpmFreeMemory0((void **)&f);
        }
        if (!e)
            e = FwpmFilterDeleteByKey0(engine, &key);
    }
    if (!e) {
        FWPM_SUBLAYER0 *s = NULL;
        e = FwpmSubLayerGetByKey0(engine, &session_id, &s);
        if (e == FWP_E_SUBLAYER_NOT_FOUND)
            e = 0;
        else if (!e) {
            BOOL own = s->displayData.name &&
                       !wcscmp(s->displayData.name, owner) &&
                       s->weight == 0xfff0;
            FwpmFreeMemory0((void **)&s);
            e = own ? FwpmSubLayerDeleteByKey0(engine, &session_id)
                    : ERROR_INVALID_OWNER;
        }
    }
    if (!e)
        e = FwpmTransactionCommit0(engine);
    if (e)
        FwpmTransactionAbort0(engine);
    else
        installed = 0;
    (void)count;
    return e;
}
static DWORD remove_owned(void) {
    ULONGLONG start = GetTickCount64();
    DWORD result = delete_owned();
    metrics.cleanup_ms = GetTickCount64() - start;
    return result;
}
static BOOL any_existing(void) {
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user) {
        BOOL active;
        return ClaudeTakeoverFind(&takeover, FALSE, &active, NULL) || active;
    }
#endif
    if (user_identity)
        return IsValidSid(account.sid) && SessionAccountAlive(&account);
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return TRUE;
    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    BOOL found = FALSE;
    for (BOOL more = Process32FirstW(snapshot, &entry); more && !found;
         more = Process32NextW(snapshot, &entry)) {
        for (unsigned i = 0; i < image_count; ++i) {
            const wchar_t *name = wcsrchr(images[i], L'\\');
            if (!name || _wcsicmp(name + 1, entry.szExeFile))
                continue;
            HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                   entry.th32ProcessID);
            if (!p) {
                found = TRUE;
                break;
            }
            found = same_image(p, images[i]);
            CloseHandle(p);
            if (found)
                break;
        }
    }
    CloseHandle(snapshot);
    return found;
}
#ifdef PH_CLAUDE_TAKEOVER
#define TAKEOVER_EXIT_QUIET_MS 2000

static DWORD block_replacement(HANDLE process) {
    wchar_t path[1024];
    DWORD length = ARRAYSIZE(path);
    if (!QueryFullProcessImageNameW(process, 0, path, &length))
        return GetLastError();
    const wchar_t *image = !wcsncmp(path, L"\\\\?\\", 4) ? path + 4 : path;
    if (!_wcsicmp(image, images[0]))
        return ERROR_SUCCESS;
    return add_component(image, TRUE);
}

static const char *confirm_takeover_exit(DWORD quiet_ms, DWORD *error) {
    ULONGLONG deadline = GetTickCount64() + quiet_ms;
    for (;;) {
        BOOL active;
        *error = ClaudeTakeoverFind(&takeover, FALSE, &active, block_replacement);
        if (*error)
            return "takeover_exit_unconfirmed";
        if (active) {
            *error = ERROR_BUSY;
            return "takeover_application_still_running";
        }
        if (GetTickCount64() >= deadline)
            return NULL;
        Sleep(200);
    }
}
#endif
static DWORD listener_pid(void) {
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET,
                        TCP_TABLE_OWNER_PID_LISTENER, 0);
    PMIB_TCPTABLE_OWNER_PID table = HeapAlloc(GetProcessHeap(), 0, size);
    if (!table)
        return 0;
    DWORD pid = 0;
    if (!GetExtendedTcpTable(table, &size, FALSE, AF_INET,
                             TCP_TABLE_OWNER_PID_LISTENER, 0))
        for (DWORD i = 0; i < table->dwNumEntries; ++i)
            if (ntohs((USHORT)table->table[i].dwLocalPort) == proxy_port &&
                table->table[i].dwLocalAddr == htonl(0x7f000001)) {
                pid = table->table[i].dwOwningPid;
                break;
            }
    HeapFree(GetProcessHeap(), 0, table);
    return pid;
}
static HANDLE named_process(const wchar_t *name) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return NULL;
    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    HANDLE result = NULL;
    for (BOOL more = Process32FirstW(snapshot, &entry); more;
         more = Process32NextW(snapshot, &entry))
        if (!_wcsicmp(entry.szExeFile, name)) {
            if (result) {
                CloseHandle(result);
                result = NULL;
                break;
            }
            result =
                OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                            FALSE, entry.th32ProcessID);
        }
    CloseHandle(snapshot);
    return result;
}
// Resolve the current loopback listener to the core inside its live v2rayN
// parent's installation. Only process metadata is read; never open node files.
static BOOL v2rayn_owner(DWORD *pid, ULONGLONG *born) {
    *pid = listener_pid();
    HANDLE core = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                              FALSE, *pid);
    if (!core)
        return FALSE;
    *born = creation(core);
    DWORD parent_id = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    if (snapshot != INVALID_HANDLE_VALUE) {
        for (BOOL more = Process32FirstW(snapshot, &entry); more;
             more = Process32NextW(snapshot, &entry))
            if (entry.th32ProcessID == *pid) {
                parent_id = entry.th32ParentProcessID;
                break;
            }
        CloseHandle(snapshot);
    }
    HANDLE manager = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, parent_id);
    BOOL ok = FALSE;
    if (manager) {
        wchar_t path[2048], expected[2112];
        DWORD length = _countof(path);
        ULONGLONG manager_born = creation(manager);
        if (manager_born && manager_born <= *born &&
            QueryFullProcessImageNameW(manager, 0, path, &length)) {
            wchar_t *base = wcsrchr(path, L'\\');
            if (base && !_wcsicmp(base + 1, L"v2rayN.exe")) {
                *base = 0;
                swprintf_s(expected, _countof(expected),
                           L"%ls\\bin\\xray\\xray.exe", path);
                ok = same_image(core, expected);
                if (!ok) {
                    swprintf_s(expected, _countof(expected),
                               L"%ls\\bin\\sing_box\\sing-box.exe", path);
                    ok = same_image(core, expected);
                }
            }
        }
        ok = ok && WaitForSingleObject(manager, 0) == WAIT_TIMEOUT;
        CloseHandle(manager);
    }
    ok = ok && listener_pid() == *pid &&
         WaitForSingleObject(core, 0) == WAIT_TIMEOUT;
    CloseHandle(core);
    return ok;
}
static BOOL trusted_proxy(HANDLE process, DWORD pid, ULONGLONG born) {
    if (!process || !born || creation(process) != born || GetProcessId(process) != pid ||
        WaitForSingleObject(process, 0) != WAIT_TIMEOUT || !same_image(process, proxy_image))
        return FALSE;
    HANDLE token;
    BYTE user[256];
    DWORD length;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return FALSE;
    BOOL valid = GetTokenInformation(token, TokenUser, user, sizeof(user), &length) &&
                 EqualSid(((TOKEN_USER *)user)->User.Sid, proxy_sid);
    CloseHandle(token);
    return valid && listener_pid() == pid;
}

static HANDLE verified_listener(void) {
    DWORD pid;
    ULONGLONG born;
    if (!v2rayn_owner(&pid, &born))
        return NULL;
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process && !trusted_proxy(process, pid, born)) {
        CloseHandle(process);
        return NULL;
    }
    return process;
}
static BOOL tun_ok(BOOL initial) {
    if (lab || (user_identity && !require_tun))
        return TRUE;
    SOCKADDR_INET destination = {0};
    destination.Ipv4.sin_family = AF_INET;
    destination.Ipv4.sin_addr.s_addr = htonl(0x01010101);
    MIB_IPFORWARD_ROW2 route;
    SOCKADDR_INET source;
    if (GetBestRoute2(NULL, 0, NULL, &destination, 0, &route, &source))
        return FALSE;
    MIB_IF_ROW2 row = {0};
    row.InterfaceLuid = route.InterfaceLuid;
    if (GetIfEntry2(&row) || row.OperStatus != IfOperStatusUp)
        return FALSE;
    if (initial) {
        if (!wcsstr(row.Description, L"sing-tun") &&
            !wcsstr(row.Alias, L"singbox_tun"))
            return FALSE;
        tun_luid = route.InterfaceLuid;
        tun_index = route.InterfaceIndex;
    }
    return route.InterfaceLuid.Value == tun_luid.Value;
}
static BOOL ipv4_public(const char *text) {
    IN_ADDR addr;
    char canonical[16];
    if (InetPtonA(AF_INET, text, &addr) != 1 ||
        !InetNtopA(AF_INET, &addr, canonical, sizeof(canonical)) ||
        strcmp(canonical, text))
        return FALSE;
    UINT32 v = ntohl(addr.s_addr);
    return (v >> 24) != 0 && (v >> 24) != 10 && (v >> 24) != 127 &&
           (v >> 24) < 224 && (v & 0xfff00000) != 0xac100000 &&
           (v & 0xffff0000) != 0xc0a80000 && (v & 0xffff0000) != 0xa9fe0000 &&
           (v & 0xffc00000) != 0x64400000 && (v >> 8) != 0xc00000 &&
           (v >> 8) != 0xc00002 && (v >> 8) != 0xc05863 &&
           (v >> 17) != (0xc6120000 >> 17) && (v >> 8) != 0xc63364 &&
           (v >> 8) != 0xcb0071;
}
static const struct exit_endpoint {
    const char *name;
    const wchar_t *host, *path;
} exit_endpoints[] = {
    {"api.ipify.org", L"api.ipify.org", L"/"},
    {"ifconfig.me/ip", L"ifconfig.me", L"/ip"},
};

struct exit_attempt {
    const char *stage;
    DWORD elapsed, error, http_status;
};

struct exit_report {
    struct exit_attempt attempts[ARRAYSIZE(exit_endpoints)];
    unsigned count;
    DWORD elapsed;
};

struct exit_request {
    HANDLE ready;
    volatile LONG references;
    DWORD error, bytes;
    char body[16];
};

static void release_exit_request(struct exit_request *request) {
    if (!InterlockedDecrement(&request->references)) {
        if (request->ready)
            CloseHandle(request->ready);
        HeapFree(GetProcessHeap(), 0, request);
    }
}

static void CALLBACK exit_callback(HINTERNET handle, DWORD_PTR context,
                                   DWORD event, LPVOID info, DWORD length) {
    (void)handle;
    struct exit_request *request = (struct exit_request *)context;
    if (!request)
        return;
    switch (event) {
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        // WinHTTP can still deliver callbacks after the caller closes the request.
        release_exit_request(request);
        return;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        request->error = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        request->bytes = length;
        request->error = 0;
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        request->error = 0;
        break;
    default:
        return;
    }
    SetEvent(request->ready);
}

static DWORD wait_exit_request(struct exit_request *request, ULONGLONG deadline) {
    ULONGLONG now = GetTickCount64();
    if (now >= deadline)
        return ERROR_WINHTTP_TIMEOUT;

    HANDLE events[] = {stop_checks, request->ready};
    DWORD result = stop_checks
        ? WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE, (DWORD)(deadline - now))
        : WaitForSingleObject(request->ready, (DWORD)(deadline - now));
    if (stop_checks && result == WAIT_OBJECT_0)
        return ERROR_OPERATION_ABORTED;
    if (result == WAIT_FAILED)
        return GetLastError();
    if (result == WAIT_TIMEOUT || GetTickCount64() >= deadline)
        return ERROR_WINHTTP_TIMEOUT;
    return request->error;
}

static DWORD read_exit_body(HINTERNET handle, struct exit_request *request,
                            ULONGLONG deadline, char out[64]) {
    DWORD used = 0;
    // Require the complete bounded response. A partial read can look like an IP.
    while (used < sizeof(request->body)) {
        if (!WinHttpReadData(handle, request->body + used,
                             (DWORD)sizeof(request->body) - used, NULL))
            return GetLastError();
        DWORD error = wait_exit_request(request, deadline);
        if (error)
            return error;
        if (!request->bytes) {
            request->body[used] = 0;
            if (strlen(request->body) != used || !ipv4_public(request->body))
                break;
            strcpy_s(out, 64, request->body);
            return 0;
        }
        used += request->bytes;
    }
    return ERROR_INVALID_DATA;
}

static DWORD query_exit_host(const struct exit_endpoint *endpoint, ULONGLONG deadline,
                             struct exit_attempt *attempt, char out[64]) {
    ULONGLONG started = GetTickCount64();
    HINTERNET session = NULL, connection = NULL, handle = NULL;
    DWORD error = ERROR_NOT_ENOUGH_MEMORY;
    attempt->stage = "setup";
    struct exit_request *request = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*request));
    if (!request)
        goto done;
    request->references = 1;
    request->ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!request->ready)
        goto setup_error;

    wchar_t proxy[64];
    swprintf_s(proxy, ARRAYSIZE(proxy), L"127.0.0.1:%u", proxy_port);
    session = WinHttpOpen(L"ProxyHarbor/0.2", WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                          proxy, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    if (!session || !WinHttpSetTimeouts(session, EXIT_ATTEMPT_MS, EXIT_ATTEMPT_MS,
                                       EXIT_ATTEMPT_MS, EXIT_ATTEMPT_MS))
        goto setup_error;
    connection = WinHttpConnect(session, endpoint->host, 443, 0);
    if (!connection)
        goto setup_error;
    handle = WinHttpOpenRequest(connection, L"GET", endpoint->path, NULL,
                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS;
    DWORD_PTR context = (DWORD_PTR)request;
    if (!handle || !WinHttpSetOption(handle, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)) ||
        !WinHttpSetOption(handle, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context)) ||
        WinHttpSetStatusCallback(handle, exit_callback, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS |
                                 WINHTTP_CALLBACK_FLAG_HANDLES, 0) == WINHTTP_INVALID_STATUS_CALLBACK)
        goto setup_error;
    InterlockedIncrement(&request->references);
    if (GetTickCount64() >= deadline) {
        error = ERROR_WINHTTP_TIMEOUT;
        goto done;
    }
    if (stop_checks && WaitForSingleObject(stop_checks, 0) == WAIT_OBJECT_0) {
        error = ERROR_OPERATION_ABORTED;
        goto done;
    }

    attempt->stage = "send_request";
    if (!WinHttpSendRequest(handle, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, context))
        goto setup_error;
    error = wait_exit_request(request, deadline);
    if (error)
        goto done;

    attempt->stage = "response_headers";
    if (!WinHttpReceiveResponse(handle, NULL))
        goto setup_error;
    error = wait_exit_request(request, deadline);
    if (error)
        goto done;

    DWORD size = sizeof(attempt->http_status);
    if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &attempt->http_status,
                             &size, WINHTTP_NO_HEADER_INDEX))
        goto setup_error;
    if (attempt->http_status != 200) {
        error = ERROR_WINHTTP_INVALID_SERVER_RESPONSE;
        goto done;
    }
    attempt->stage = "response_body";
    error = read_exit_body(handle, request, deadline, out);
    if (!error)
        attempt->stage = "complete";
    goto done;

setup_error:
    error = GetLastError();
    if (!error)
        error = ERROR_INVALID_DATA;
done:
    attempt->elapsed = (DWORD)(GetTickCount64() - started);
    attempt->error = error;
    if (handle)
        WinHttpCloseHandle(handle);
    if (connection)
        WinHttpCloseHandle(connection);
    if (session)
        WinHttpCloseHandle(session);
    if (request)
        release_exit_request(request);
    return error;
}

static DWORD query_exit(char out[64], struct exit_report *report, ULONGLONG deadline) {
    ULONGLONG started = GetTickCount64();
    DWORD error = ERROR_WINHTTP_TIMEOUT;
    for (unsigned i = 0; i < ARRAYSIZE(exit_endpoints); ++i) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline)
            break;
        ULONGLONG attempt_deadline = now + EXIT_ATTEMPT_MS;
        if (attempt_deadline > deadline)
            attempt_deadline = deadline;
        DWORD result = query_exit_host(&exit_endpoints[i], attempt_deadline,
                                       &report->attempts[report->count++], out);
        if (!i || !result || result == ERROR_OPERATION_ABORTED)
            error = result;
        if (!result || result == ERROR_OPERATION_ABORTED)
            break;
    }
    report->elapsed = (DWORD)(GetTickCount64() - started);
    return error;
}

// Called with the exit lock held. A late probe cannot extend an expired window.
static void expire_exit(ULONGLONG now) {
    if (!lab && exit_health.fault == EXIT_HEALTHY &&
        (!exit_health.last_check || now - exit_health.last_check >= EXIT_MAX_AGE_MS))
        exit_health.fault = EXIT_EXPIRED;
}

static BOOL both_endpoints_failed(const struct exit_report *report) {
    if (report->count != ARRAYSIZE(exit_endpoints))
        return FALSE;
    for (unsigned i = 0; i < report->count; ++i)
        if (!report->attempts[i].error || report->attempts[i].error == ERROR_OPERATION_ABORTED)
            return FALSE;
    return TRUE;
}

static struct exit_health record_exit_round(BOOL initial, BOOL success, BOOL mismatch,
                                            ULONGLONG completed, const SYSTEMTIME *checked_at,
                                            ULONGLONG generation, const struct exit_report *report) {
    AcquireSRWLockExclusive(&exit_lock);
    // Terminal even during a hold. A later probe must never reopen this Job.
    if (exit_health.forced_stop || exit_health.fault == EXIT_BOTH_FAILED) {
        struct exit_health terminal = exit_health;
        ReleaseSRWLockExclusive(&exit_lock);
        return terminal;
    }
    // A verified different address takes precedence over an expired or
    // retrying probe, even when the supervisor is waiting for a new route.
    if (current_user && !initial && success && mismatch) {
        exit_health.fault = EXIT_MISMATCH;
        if (exit_health.failures < UINT_MAX)
            ++exit_health.failures;
        force_stop_locked("exit_mismatch");
    } else if (current_user && !initial && !success && both_endpoints_failed(report)) {
        exit_health.fault = EXIT_BOTH_FAILED;
        force_stop_locked("exit_unverified");
        if (exit_health.failures < UINT_MAX)
            ++exit_health.failures;
    } else {
        if (!initial)
            expire_exit(completed);
        if (holding && generation == probe_generation && success && !mismatch) {
            exit_health.fault = EXIT_HEALTHY;
            verified_generation = generation;
        }
        if (exit_health.fault == EXIT_HEALTHY || holding) {
            if (success && !mismatch) {
                exit_health.last_check = completed;
                exit_health.last_success_at = *checked_at;
                exit_health.failures = 0;
            } else {
                if (exit_health.failures < UINT_MAX)
                    ++exit_health.failures;
                if (mismatch)
                    exit_health.fault = EXIT_MISMATCH;
                else if (initial)
                    exit_health.fault = EXIT_START_FAILED;
                else if (exit_health.failures >= EXIT_FAILURE_LIMIT)
                    exit_health.fault = EXIT_REPEATED_FAILURE;
            }
        }
    }
    struct exit_health health = exit_health;
    if (!holding && health.fault != EXIT_HEALTHY && exit_alarm)
        SetEvent(exit_alarm);
    ReleaseSRWLockExclusive(&exit_lock);
    return health;
}

static void record_exit_history(const SYSTEMTIME *checked_at, DWORD error, DWORD elapsed,
                                BOOL matches, unsigned failures) {
    char stamp[32];
    exit_timestamp(stamp, checked_at);
    AcquireSRWLockExclusive(&exit_history_lock);
    struct exit_history_entry *entry = &exit_history[exit_history_next];
    memcpy(entry->checked, stamp, sizeof(entry->checked));
    entry->error = error;
    entry->elapsed = elapsed;
    entry->matches = matches;
    entry->failures = failures;
    exit_history_next = (exit_history_next + 1) % EXIT_HISTORY;
    if (exit_history_count < EXIT_HISTORY)
        ++exit_history_count;
    ReleaseSRWLockExclusive(&exit_history_lock);
}

static void write_exit_history(char *out, size_t size) {
    size_t used = 0;
    out[0] = 0;
    AcquireSRWLockShared(&exit_history_lock);
    unsigned count = exit_history_count;
    unsigned first = (exit_history_next + EXIT_HISTORY - count) % EXIT_HISTORY;
    for (unsigned i = 0; i < count; ++i) {
        const struct exit_history_entry *entry = &exit_history[(first + i) % EXIT_HISTORY];
        int written = sprintf_s(out + used, size - used,
            "%s{\"checkedAt\":\"%s\",\"error\":%lu,\"elapsedMs\":%lu,\"matchesExpected\":%s,\"failures\":%u}",
            i ? "," : "", entry->checked, entry->error, entry->elapsed,
            entry->matches ? "true" : "false", entry->failures);
        if (written < 0)
            break;
        used += (size_t)written;
    }
    ReleaseSRWLockShared(&exit_history_lock);
}

static void write_exit_report(const char *observed, DWORD error, BOOL matches,
                              const struct exit_report *report, const SYSTEMTIME *checked_at,
                              const struct exit_health *health) {
    if (!directory[0])
        return;
    char checked[32], last_success[32], attempts[320] = "", history[900], result[2048];
    exit_timestamp(checked, checked_at);
    exit_timestamp(last_success, &health->last_success_at);
    size_t used = 0;
    for (unsigned i = 0; i < report->count; ++i) {
        const struct exit_attempt *attempt = &report->attempts[i];
        int written = sprintf_s(attempts + used, sizeof(attempts) - used,
            "%s{\"endpoint\":\"%s\",\"stage\":\"%s\",\"elapsedMs\":%lu,\"error\":%lu,\"httpStatus\":%lu}",
            i ? "," : "", exit_endpoints[i].name, attempt->stage, attempt->elapsed,
            attempt->error, attempt->http_status);
        if (written < 0)
            return;
        used += (size_t)written;
    }
    write_exit_history(history, sizeof(history));
    sprintf_s(result, sizeof(result),
        "{\"proxySucceeded\":%s,\"proxyError\":%lu,\"path\":\"explicit_proxy_only\","
        "\"expected\":\"%s\",\"observed\":\"%s\",\"matchesExpected\":%s,\"failures\":%u,"
        "\"failureLimit\":%u,\"checkedAt\":\"%s\",\"lastSuccessAt\":\"%s\",\"stopCause\":\"%s\","
        "\"elapsedMs\":%lu,\"attempts\":[%s],\"history\":[%s]}\n",
        error ? "false" : "true", error, expected_exit, error ? "" : observed,
        matches ? "true" : "false", health->failures, EXIT_FAILURE_LIMIT, checked,
        last_success, exit_stop_cause(health->fault), report->elapsed, attempts, history);
    if (write_file(L"exit-check.tmp", result)) {
        wchar_t from[1200], to[1200];
        path_for(from, ARRAYSIZE(from), L"exit-check.tmp");
        path_for(to, ARRAYSIZE(to), L"exit-check.json");
        MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
    // Retain the most recent failed round even after a retry succeeds.
    if ((error || !matches) && write_file(L"exit-failure.tmp", result)) {
        wchar_t from[1200], to[1200];
        path_for(from, ARRAYSIZE(from), L"exit-failure.tmp");
        path_for(to, ARRAYSIZE(to), L"exit-failure.json");
        MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
}

static BOOL exit_ok(BOOL initial, DWORD *startup_error) {
    if (lab) {
        if (initial)
            strcpy_s(observed_exit, 64, "fixture");
        return TRUE;
    }

    AcquireSRWLockShared(&exit_lock);
    ULONGLONG generation = probe_generation;
    BOOL retry_blocked = holding;
    ReleaseSRWLockShared(&exit_lock);
    ULONGLONG deadline = GetTickCount64() + EXIT_ATTEMPT_MS * ARRAYSIZE(exit_endpoints);
    if (!initial && !retry_blocked) {
        ULONGLONG expires = exit_snapshot().last_check + EXIT_MAX_AGE_MS;
        if (expires < deadline)
            deadline = expires;
    }
    char observed[64] = {0};
    struct exit_report report = {0};
    HANDLE listener = current_user && require_tun ? verified_listener() : NULL;
    DWORD error = current_user && require_tun && !listener ? ERROR_INVALID_OWNER :
                  query_exit(observed, &report, deadline);
    if (listener) {
        if (WaitForSingleObject(listener, 0) != WAIT_TIMEOUT || listener_pid() != GetProcessId(listener))
            error = ERROR_INVALID_OWNER;
        CloseHandle(listener);
    }
    if (error == ERROR_OPERATION_ABORTED)
        return FALSE;

    const char *baseline = expected_exit[0] ? expected_exit : observed_exit;
    BOOL mismatch = !error && baseline[0] && strcmp(observed, baseline) != 0;
    SYSTEMTIME checked_at;
    GetSystemTime(&checked_at);
    struct exit_health health = record_exit_round(initial, !error, mismatch, GetTickCount64(), &checked_at, generation, &report);
    if (initial) {
        *startup_error = mismatch ? ERROR_INVALID_DATA : error;
        if (health.fault == EXIT_HEALTHY)
            strcpy_s(observed_exit, 64, observed);
    }
    record_exit_history(&checked_at, error, report.elapsed, !error && !mismatch, health.failures);
    write_exit_report(observed, error, !error && !mismatch, &report, &checked_at, &health);
    return health.fault == EXIT_HEALTHY;
}

static const char *exit_stop_reason(void) {
    AcquireSRWLockExclusive(&exit_lock);
    expire_exit(GetTickCount64());
    enum exit_fault fault = exit_health.fault;
    const char *forced = exit_health.forced_stop;
    ReleaseSRWLockExclusive(&exit_lock);
    if (forced)
        return forced;
    if (fault == EXIT_MISMATCH)
        return "exit_mismatch";
    return fault == EXIT_HEALTHY ? NULL : "exit_unverified";
}
static DWORD events_begin(void) {
    FWP_VALUE0 *v = NULL;
    DWORD e = FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &v);
    if (e)
        return e;
    if (v->type != FWP_UINT32 || v->uint32 > 1) {
        FwpmFreeMemory0((void **)&v);
        return ERROR_INVALID_DATA;
    }
    previous_events = v->uint32;
    FwpmFreeMemory0((void **)&v);
    char text[16];
    sprintf_s(text, 16, "%u\n", previous_events);
    if (!write_file(L"events.previous", text))
        return ERROR_WRITE_FAULT;
    events_saved = TRUE;
    if (!previous_events) {
        FWP_VALUE0 on = {0};
        on.type = FWP_UINT32;
        on.uint32 = 1;
        e = FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &on);
    }
    GetSystemTimeAsFileTime(&began);
    return e;
}
static BOOL events_restore(void) {
    if (!events_saved)
        return TRUE;
    FWP_VALUE0 v = {0};
    v.type = FWP_UINT32;
    v.uint32 = previous_events;
    if (FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &v))
        return FALSE;
    FWP_VALUE0 *actual = NULL;
    BOOL ok = FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS,
                                   &actual) == 0;
    if (ok)
        ok = actual && actual->type == FWP_UINT32 &&
             actual->uint32 == previous_events;
    if (actual)
        FwpmFreeMemory0((void **)&actual);
    return ok;
}
static DWORD WINAPI check_exits(LPVOID unused) {
    (void)unused;
    if (lab)
        return 0;
    const DWORD interval = current_user ? EXIT_INTERVAL_MS : LEGACY_EXIT_INTERVAL_MS;
    ULONGLONG next = exit_snapshot().last_check + interval;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        DWORD wait = next > now ? (DWORD)(next - now) : 0;
        HANDLE signals[] = {stop_checks, probe_now};
        DWORD signal = WaitForMultipleObjects(ARRAYSIZE(signals), signals, FALSE, wait);
        if (signal != WAIT_TIMEOUT && signal != WAIT_OBJECT_0 + 1)
            break;
        ULONGLONG started = GetTickCount64();
        if (!exit_ok(FALSE, NULL) && !current_user)
            break;
        struct exit_health health = exit_snapshot();
        if (health.forced_stop)
            break;
        next = health.failures
            ? GetTickCount64() + EXIT_RETRY_MS
            : started + interval;
    }
    return 0;
}
static DWORD load_events_previous(void) {
    wchar_t path[1200];
    path_for(path, 1200, L"events.previous");
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : GetLastError();
    char data[4];
    DWORD size = GetFileSize(file, NULL), read = 0;
    BOOL ok = size == 2 && ReadFile(file, data, 2, &read, NULL) && read == 2 &&
              (data[0] == '0' || data[0] == '1') && data[1] == '\n';
    CloseHandle(file);
    if (!ok)
        return ERROR_INVALID_DATA;
    previous_events = (UINT32)(data[0] - '0');
    events_saved = TRUE;
    return 0;
}
static int blocked_event(void) {
    FWP_VALUE0 *enabled = NULL;
    DWORD setting =
        FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &enabled);
    BOOL collecting = !setting && enabled && enabled->type == FWP_UINT32 &&
                      enabled->uint32 == 1;
    if (enabled)
        FwpmFreeMemory0((void **)&enabled);
    if (!collecting)
        return -1;
    FWPM_NET_EVENT_ENUM_TEMPLATE0 query = {0};
    query.startTime = began;
    GetSystemTimeAsFileTime(&query.endTime);
    HANDLE enumeration = NULL;
    if (FwpmNetEventCreateEnumHandle0(engine, &query, &enumeration))
        return -1;
    int matched = 0;
    for (unsigned page = 0; page < 64 && !matched; ++page) {
        FWPM_NET_EVENT0 **events = NULL;
        UINT32 count = 0;
        DWORD e = FwpmNetEventEnum0(engine, enumeration, 256, &events, &count);
        if (e) {
            matched = -1;
            if (events)
                FwpmFreeMemory0((void **)&events);
            break;
        }
        for (UINT32 i = 0; i < count && !matched; ++i) {
            FWPM_NET_EVENT0 *event = events[i];
            if (event->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP ||
                !event->classifyDrop)
                continue;
            for (unsigned image = 0; image < image_count && !matched; ++image)
                for (unsigned rule = 0; rule < BASE_RULES; ++rule)
                    if (event->classifyDrop->filterId ==
                        rule_ids(image)[rule]) {
                        SYSTEMTIME utc;
                        if (FileTimeToSystemTime(&event->header.timeStamp,
                                                 &utc))
                            sprintf_s(blocked_at, sizeof(blocked_at),
                                      "%04u-%02u-%02uT%02u:%02u:%02uZ",
                                      utc.wYear, utc.wMonth, utc.wDay,
                                      utc.wHour, utc.wMinute, utc.wSecond);
                        blocked_filter = event->classifyDrop->filterId;
                        strcpy_s(block_direction, sizeof(block_direction),
                                 rule >= 4 ? "inbound" : "outbound");
                        blocked_remote[0] = 0;
                        if ((event->header.flags &
                             FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) &&
                            (event->header.flags &
                             FWPM_NET_EVENT_FLAG_IP_VERSION_SET)) {
                            if (event->header.ipVersion == FWP_IP_VERSION_V6)
                                inet_ntop(AF_INET6,
                                          event->header.remoteAddrV6.byteArray16,
                                          blocked_remote,
                                          sizeof(blocked_remote));
                            else if (event->header.ipVersion ==
                                     FWP_IP_VERSION_V4) {
                                UINT32 address = event->header.remoteAddrV4;
                                sprintf_s(blocked_remote, sizeof(blocked_remote),
                                          "%u.%u.%u.%u", (address >> 24) & 0xffu,
                                          (address >> 16) & 0xffu,
                                          (address >> 8) & 0xffu,
                                          address & 0xffu);
                            }
                        }
                        if (event->header.flags &
                            FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET)
                            blocked_protocol = event->header.ipProtocol;
                        if (event->header.flags &
                            FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET)
                            blocked_remote_port = event->header.remotePort;
                        matched = 1;
                        break;
                    }
        }
        if (events)
            FwpmFreeMemory0((void **)&events);
        if (count < 256)
            break;
        if (page == 63)
            matched = -1;
    }
    FwpmNetEventDestroyEnumHandle0(engine, enumeration);
    return matched;
}
static DWORD active_processes(void) {
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user)
        return takeover.root && WaitForSingleObject(takeover.root, 0) == WAIT_TIMEOUT;
#endif
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
                                   &info, sizeof(info), NULL))
        return MAXDWORD;
    return info.ActiveProcesses;
}
static DWORD component_failure(const char *phase, DWORD pid, DWORD error) {
    char report[128];
    sprintf_s(report, sizeof(report), "{\"phase\":\"%s\",\"pid\":%lu,\"error\":%lu}\n",
              phase, pid, error);
    write_file(L"component-check.json", report);
    return error;
}
static DWORD check_components(void) {
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user)
        return ClaudeTakeoverHealth(&takeover);
#endif
    ULONG_PTR storage[258];
    JOBOBJECT_BASIC_PROCESS_ID_LIST *list = (void *)storage;
    if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, list,
                                   sizeof(storage), NULL))
        return component_failure("job_members", 0, GetLastError());
    if (list->NumberOfAssignedProcesses != list->NumberOfProcessIdsInList ||
        list->NumberOfProcessIdsInList > 256)
        return component_failure("job_members", 0, ERROR_MORE_DATA);
    for (DWORD i = 0; i < list->NumberOfProcessIdsInList; ++i) {
        DWORD pid = (DWORD)list->ProcessIdList[i];
        HANDLE p;
        DWORD error = SessionOpenJobProcess(job, pid, &p);
        if (error)
            return component_failure("job_process_handle", pid, error);
        if (!p)
            continue;
        BOOL match = FALSE;
        if (user_identity) {
            error = SessionAccountProcessIdentity(&account, p);
            DWORD wait = WaitForSingleObject(p, 0);
            DWORD wait_error = wait == WAIT_FAILED ? GetLastError() : 0;
            CloseHandle(p);
            if (wait_error)
                return component_failure("process_state", pid, wait_error);
            if (error && wait != WAIT_OBJECT_0)
                return component_failure("process_identity", pid, error);
            continue;
        }
        for (unsigned j = 0; j < image_count; ++j)
            if (same_image(p, images[j])) {
                match = TRUE;
                break;
            }
        if (!match) {
            wchar_t system[1024];
            if (GetSystemDirectoryW(system, 1000)) {
                wcscat_s(system, 1024, L"\\conhost.exe");
                match = same_image(p, system);
            }
        }
        if (!match) {
            wchar_t full[1024];
            DWORD length = 1024;
            if (QueryFullProcessImageNameW(p, 0, full, &length)) {
                char text[4096];
                int n = WideCharToMultiByte(CP_UTF8, 0, full, -1, text,
                                            sizeof(text), NULL, NULL);
                if (n > 0)
                    write_file(L"unlisted-component.txt", text);
            }
        }
        DWORD wait = WaitForSingleObject(p, 0);
        CloseHandle(p);
        if (!match && wait != WAIT_OBJECT_0)
            return component_failure("process_image", pid, ERROR_INVALID_OWNER);
    }
    return ERROR_SUCCESS;
}
#ifdef PH_CLAUDE_MSIX
static DWORD unregister_claude(void) {
    wchar_t diagnostic[1200];
    path_for(diagnostic, ARRAYSIZE(diagnostic), L"claude-package-cleanup.log");
    DWORD error = ClaudeMSIXUnregister(&account, diagnostic);
    if (error) {
        FILE *file = NULL;
        fprintf(stderr, "Claude temporary package cleanup failed (%lu)\n", error);
        if (!_wfopen_s(&file, diagnostic, L"rb") && file) {
            char bytes[4096];
            size_t count = fread(bytes, 1, sizeof(bytes), file);
            fwrite(bytes, 1, count, stderr);
            fclose(file);
        }
        fflush(stderr);
    }
    return error;
}

static DWORD resume_claude(HANDLE launcher, DWORD *pid, const char **stage) {
    *stage = "handoff_open";
    wchar_t path[1200];
    swprintf_s(path, ARRAYSIZE(path), L"%ls\\claude-suspended.txt", account.profile);
    HANDLE file = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_SHARING_VIOLATION
                   ? ERROR_IO_PENDING : error;
    }
    *stage = "handoff_record";
    BY_HANDLE_FILE_INFORMATION info;
    char record[128] = {0}, canonical[128];
    DWORD bytes = 0, recorded_pid = 0, thread_id = 0;
    ULONGLONG born = 0, process_handle = 0, thread_handle = 0;
    BOOL valid = GetFileType(file) == FILE_TYPE_DISK && GetFileInformationByHandle(file, &info) &&
                 !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
                 info.nNumberOfLinks == 1 && !info.nFileSizeHigh && info.nFileSizeLow < sizeof(record) &&
                 ReadFile(file, record, sizeof(record) - 1, &bytes, NULL) && bytes == info.nFileSizeLow &&
                 sscanf_s(record, "%lu %lu %llu %llu %llu", &recorded_pid, &thread_id, &born,
                          &process_handle, &thread_handle) == 5 &&
                 recorded_pid && recorded_pid < 0x80000000 && thread_id && born &&
                 process_handle && thread_handle &&
                 sprintf_s(canonical, sizeof(canonical), "%lu %lu %llu %llu %llu\n",
                           recorded_pid, thread_id, born, process_handle, thread_handle) == (int)bytes &&
                 !memcmp(record, canonical, bytes);
    CloseHandle(file);
    if (!valid)
        return ERROR_INVALID_DATA;

    HANDLE app = NULL, thread = NULL;
    *stage = "process_handle";
    if (!DuplicateHandle(launcher, (HANDLE)(ULONG_PTR)process_handle, GetCurrentProcess(), &app,
                         PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SET_QUOTA | SYNCHRONIZE,
                         FALSE, 0))
        return GetLastError();
    BOOL belongs = FALSE;
    DWORD error = 0;
    *stage = "thread_handle";
    if (!DuplicateHandle(launcher, (HANDLE)(ULONG_PTR)thread_handle, GetCurrentProcess(), &thread,
                         THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
        error = GetLastError();
    } else {
        *stage = "process_identity";
        if (GetProcessId(app) != recorded_pid || GetThreadId(thread) != thread_id ||
            GetProcessIdOfThread(thread) != recorded_pid || creation(app) != born ||
            !ClaudeMSIXMatches(app, images[0], claude_package, account.sid) ||
            WaitForSingleObject(app, 0) != WAIT_TIMEOUT)
            error = ERROR_INVALID_OWNER;
    }
    if (!error) {
        *stage = "job_membership";
        if (!IsProcessInJob(app, job, &belongs))
            error = GetLastError();
    }
    if (!error && !belongs) {
        // AppX activation can run in a Windows Job outside the launcher's
        // hierarchy. Windows only permits nesting into an empty new Job.
        HANDLE app_job = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!app_job || !SetInformationJobObject(app_job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
            !AssignProcessToJobObject(app_job, app) || !IsProcessInJob(app, app_job, &belongs) || !belongs)
            error = 0x82040000 | (GetLastError() & 0xffff);
        if (!error) {
            CloseHandle(job);
            job = app_job;
        } else if (app_job)
            CloseHandle(app_job);
    }
    if (!error) {
        *stage = "policy_verification";
        if (exit_stop_reason() || !tun_ok(FALSE) ||
            WaitForSingleObject(parent, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT || listener_pid() != expected_proxy_pid ||
            !verify_filters() || blocked_event() != 0 || (system_dns_enabled && SystemDNSVerify(&dns_guard))) {
            error = ERROR_INVALID_STATE;
        } else {
            *stage = "thread_resume";
            DWORD previous = ResumeThread(thread);
            if (previous != 1)
                error = previous == MAXDWORD ? GetLastError() : ERROR_INVALID_STATE;
        }
    }
    if (thread)
        CloseHandle(thread);
    CloseHandle(app);
    if (!error)
        *pid = recorded_pid;
    return error;
}

static DWORD await_claude(HANDLE launcher) {
    ULONGLONG deadline = GetTickCount64() + 27000;
    while (GetTickCount64() < deadline) {
        if (exit_stop_reason() || !tun_ok(FALSE) ||
            WaitForSingleObject(parent, 0) != WAIT_TIMEOUT ||
            WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT || listener_pid() != expected_proxy_pid ||
            (system_dns_enabled && (!dns_watch || WaitForSingleObject(dns_watch, 0) != WAIT_TIMEOUT || SystemDNSVerify(&dns_guard))) ||
            !verify_filters() || blocked_event() != 0)
            return ERROR_INVALID_STATE;
        if (stop_requested())
            return ERROR_CANCELLED;
        DWORD wait = WaitForSingleObject(launcher, 200);
        if (wait == WAIT_OBJECT_0) {
            DWORD code;
            if (!GetExitCodeProcess(launcher, &code))
                return GetLastError();
            char report[96];
            sprintf_s(report, sizeof(report), "{\"helperStatus\":\"0x%08lx\"}\n", code);
            write_file(L"claude-launch.json", report);
            return ERROR_PROCESS_ABORTED;
        }
        if (wait != WAIT_TIMEOUT)
            return GetLastError();

        DWORD pid;
        const char *stage;
        DWORD error = resume_claude(launcher, &pid, &stage);
        if (error == ERROR_IO_PENDING)
            continue;
        char report[128];
        if (error) {
            sprintf_s(report, sizeof(report), "{\"resumeError\":%lu,\"stage\":\"%s\"}\n", error, stage);
            write_file(L"claude-launch.json", report);
            return error;
        }
        sprintf_s(report, sizeof(report), "{\"pid\":%lu,\"packageVerified\":true,\"jobVerified\":true}\n", pid);
        if (!write_file(L"claude-launch.json", report))
            return ERROR_WRITE_FAULT;
        child_pid = pid;
        return ERROR_SUCCESS;
    }
    write_file(L"claude-launch.json", "{\"stage\":\"handoff_timeout\"}\n");
    return ERROR_TIMEOUT;
}
#endif
static DWORD launch(void) {
    wchar_t command[4096], profile[1200];
    BOOL capture_guest = FALSE;
    if (user_identity)
        swprintf_s(profile, 1200, L"%ls\\browser", account.profile);
    else
        path_for(profile, 1200, L"profile");
    CreateDirectoryW(profile, NULL);
    if (lab && user_identity) {
        // Fixture commands live in the new account's profile, outside the
        // privileged guardian records. Production grants no target access.
        swprintf_s(
            command, 4096,
            L"\"%ls\" -session-fixture \"%ls\" -proxy-port %u -owned-profile",
            images[0], account.profile, proxy_port);
        char location[2048];
        if (!WideCharToMultiByte(CP_UTF8, 0, account.profile, -1, location,
                                 sizeof(location), NULL, NULL) ||
            !write_file(L"fixture-directory.txt", location))
            return ERROR_WRITE_FAULT;
    } else if (lab)
        swprintf_s(command, 4096,
                   L"\"%ls\" -session-fixture \"%ls\" -proxy-port %u",
                   images[0], directory, proxy_port);
    else if (desktop_client)
        swprintf_s(command, 4096,
                   L"\"%ls\" --user-data-dir=\"%ls\" --proxy-server=http://127.0.0.1:%u "
                   L"--proxy-bypass-list=\"<-loopback>\"",
                   images[0], profile, proxy_port);
    else
        swprintf_s(command, 4096,
                   L"\"%ls\" --user-data-dir=\"%ls\" --no-first-run "
                   L"--proxy-server=http://127.0.0.1:%u "
                   L"--proxy-bypass-list=\"<-loopback>\" --disable-quic "
                   L"--disable-features=MediaRouter "
                   L"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                   images[0], profile, proxy_port);
    if (!lab && !desktop_client && (!wcscmp(mode, L"chrome") || user_identity)) {
        if (user_identity)
            wcscat_s(command, _countof(command),
                     L" --host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE "
                     L"127.0.0.1\"");
        wchar_t headless[16], guest_cwd[MAX_PATH], guest_marker[32];
        if (user_identity &&
            GetEnvironmentVariableW(L"PH_GUEST_CHROME_MODE", headless, 16) &&
            GetCurrentDirectoryW(MAX_PATH, guest_cwd) &&
            !_wcsicmp(guest_cwd, L"C:\\P0Lab") &&
            GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", guest_marker,
                                    32) &&
            !wcscmp(guest_marker, L"offline-lab")) {
            if (wcscmp(headless, L"dom") && wcscmp(headless, L"hold"))
                return ERROR_INVALID_PARAMETER;
            size_t used = wcslen(command);
            swprintf_s(
                command + used, 4096 - used,
                L" --headless=new --disable-gpu %ls https://api.ipify.org/",
                !wcscmp(headless, L"dom") ? L"--dump-dom" : L"");
            capture_guest = TRUE;
        }
        wchar_t debug[16], cwd[1024], marker[32];
        if (GetEnvironmentVariableW(L"PH_GUEST_CHROME_DEBUG_PORT", debug, 16) &&
            GetCurrentDirectoryW(1024, cwd) && !_wcsicmp(cwd, L"C:\\P0Lab") &&
            GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", marker, 32) &&
            !wcscmp(marker, L"offline-lab")) {
            wchar_t *end = NULL;
            unsigned long port = wcstoul(debug, &end, 10);
            if (!end || *end || port < 1024 || port > 65535)
                return ERROR_INVALID_PARAMETER;
            size_t used = wcslen(command);
            swprintf_s(command + used, 4096 - used,
                       L" --headless=new --remote-debugging-port=%lu "
                       L"--disable-gpu about:blank",
                       port);
        }
    }
    wchar_t proxy[80];
    swprintf_s(proxy, 80, L"http://127.0.0.1:%u", proxy_port);
    SetEnvironmentVariableW(L"HTTP_PROXY", proxy);
    SetEnvironmentVariableW(L"HTTPS_PROXY", proxy);
    SetEnvironmentVariableW(L"ALL_PROXY", proxy);
    SetEnvironmentVariableW(L"NO_PROXY", L"");
    if (!wcscmp(mode, L"codex")) {
        wchar_t local[1200], roaming[1200], codex[1200];
        path_for(local, 1200, L"local");
        path_for(roaming, 1200, L"roaming");
        path_for(codex, 1200, L"codex");
        CreateDirectoryW(local, NULL);
        CreateDirectoryW(roaming, NULL);
        CreateDirectoryW(codex, NULL);
        SetEnvironmentVariableW(L"APPDATA", roaming);
        SetEnvironmentVariableW(L"LOCALAPPDATA", local);
        SetEnvironmentVariableW(L"CODEX_HOME", codex);
        SetEnvironmentVariableW(L"CODEX_ELECTRON_USER_DATA_PATH", profile);
    }
    if (user_identity) {
        const wchar_t *launch_image = images[0];
        BOOL keep_password = FALSE;
#ifdef PH_CLAUDE_MSIX
        wchar_t helper[MAX_PATH];
        if (claude_msix) {
            DWORD length = GetModuleFileNameW(NULL, helper, ARRAYSIZE(helper));
            wchar_t id[40];
            if (!length || length >= ARRAYSIZE(helper) ||
                !StringFromGUID2(&session_id, id, ARRAYSIZE(id)) ||
                swprintf_s(command, ARRAYSIZE(command), L"\"%ls\" claude-msix-launch \"%ls\" %u %ls",
                           helper, images[0], proxy_port, id) < 0)
                return ERROR_INVALID_PARAMETER;
            launch_image = helper;
            keep_password = TRUE; // Used once for AppX removal in the same identity.
        }
#endif
        PROCESS_INFORMATION process = {0};
        STARTUPINFOW startup = {0};
        startup.cb = sizeof(startup);
        HANDLE handles[3] = {0};
        if (capture_guest) {
            for (unsigned i = 0; i < 3; ++i) {
                HANDLE source = GetStdHandle(i == 0   ? STD_INPUT_HANDLE
                                             : i == 1 ? STD_OUTPUT_HANDLE
                                                      : STD_ERROR_HANDLE);
                if (!DuplicateHandle(GetCurrentProcess(), source,
                                     GetCurrentProcess(), &handles[i], 0, TRUE,
                                     DUPLICATE_SAME_ACCESS)) {
                    DWORD e = GetLastError();
                    for (unsigned n = 0; n < 3; ++n)
                        if (handles[n])
                            CloseHandle(handles[n]);
                    return e;
                }
            }
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = handles[0];
            startup.hStdOutput = handles[1];
            startup.hStdError = handles[2];
        }
        DWORD error = SessionAccountLaunch(&account, launch_image, command,
                                           proxy_port, &startup, &process, keep_password);
        for (unsigned i = 0; i < 3; ++i)
            if (handles[i])
                CloseHandle(handles[i]);
        if (error)
            return error;
#ifdef PH_CLAUDE_MSIX
        if (!claude_msix)
#endif
            child_pid = process.dwProcessId;
        if (!AssignProcessToJobObject(job, process.hProcess))
            error = GetLastError();
        HANDLE token = NULL;
        BYTE data[256];
        DWORD size = 0;
        if (!error &&
            (!OpenProcessToken(process.hProcess, TOKEN_QUERY, &token) ||
             !GetTokenInformation(token, TokenUser, data, sizeof(data),
                                  &size) ||
             !EqualSid(((TOKEN_USER *)data)->User.Sid, account.sid)))
            error = ERROR_INVALID_TOKEN;
        if (token)
            CloseHandle(token);
        if (!error && (!verify_filters() || blocked_event() != 0 ||
                       WaitForSingleObject(parent, 0) != WAIT_TIMEOUT ||
                       WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT ||
                       listener_pid() != GetProcessId(proxy_process)))
            error = ERROR_INVALID_STATE;
        if (!error && !lab && !desktop_client &&
            !SessionAccountBrowserPolicyValid(&account, proxy_port))
            error = ERROR_INVALID_STATE;
        if (!error && exit_stop_reason())
            error = ERROR_NETWORK_UNREACHABLE;
        if (!error && ResumeThread(process.hThread) == MAXDWORD)
            error = GetLastError();
#ifdef PH_CLAUDE_MSIX
        if (!error && claude_msix)
            error = await_claude(process.hProcess);
#endif
        if (error && !isolated) {
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 3000);
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return error;
    }
    HANDLE token = NULL, primary = NULL;
    PROCESS_INFORMATION process = {0};
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    startup.lpDesktop = L"winsta0\\default";
    if (!OpenProcessToken(parent, TOKEN_QUERY | TOKEN_DUPLICATE, &token))
        return GetLastError();
    if (!DuplicateTokenEx(token, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation,
                          TokenPrimary, &primary)) {
        DWORD e = GetLastError();
        CloseHandle(token);
        return e;
    }
    CloseHandle(token);
    LPWCH environment = GetEnvironmentStringsW();
    if (!environment) {
        CloseHandle(primary);
        return GetLastError();
    }
    wchar_t working[1024];
    wcscpy_s(working, 1024, images[0]);
    wchar_t *slash = wcsrchr(working, L'\\');
    if (slash)
        *slash = 0;
    BOOL created = CreateProcessWithTokenW(
        primary, 0, images[0], command,
        CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
            (lab ? CREATE_NO_WINDOW : 0),
        environment, lab ? L"C:\\P0Lab" : working, &startup, &process);
    DWORD create_error = created ? 0 : GetLastError();
    FreeEnvironmentStringsW(environment);
    CloseHandle(primary);
    if (!created)
        return create_error;
    child_pid = process.dwProcessId;
    DWORD e = 0;
    if (!AssignProcessToJobObject(job, process.hProcess))
        e = GetLastError();
    if (!e && exit_stop_reason())
        e = ERROR_NETWORK_UNREACHABLE;
    if (!e && ResumeThread(process.hThread) == MAXDWORD)
        e = GetLastError();
    if (e) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 3000);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return e;
}
static BOOL parent_valid(void) {
    parent = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                         parent_pid);
    if (!parent || creation(parent) != parent_created)
        return FALSE;
    if (lab)
        return TRUE;
    wchar_t own[1024], expected[1024];
    DWORD length = GetModuleFileNameW(NULL, own, 1024);
    if (!length)
        return FALSE;
    wchar_t *base = wcsrchr(own, L'\\');
    if (!base)
        return FALSE;
    *base = 0;
    swprintf_s(expected, 1024, L"%ls\\proxy-harbor.exe", own);
    return same_image(parent, expected);
}
static DWORD contain_proxy(void) {
    wchar_t image[1024];
    DWORD length = ARRAYSIZE(image);
    if (expected_proxy_pid == parent_pid ||
        !QueryFullProcessImageNameW(parent, 0, image, &length) ||
        !same_image(proxy_process, image))
        return ERROR_INVALID_OWNER;
    proxy_job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!proxy_job || !SetInformationJobObject(proxy_job, JobObjectExtendedLimitInformation,
                                                &limits, sizeof(limits)) ||
        !AssignProcessToJobObject(proxy_job, proxy_process))
        return GetLastError();
    return 0;
}

static DWORD stop_proxy(void) {
    if (!proxy_job)
        return 0;
    CloseHandle(proxy_job);
    proxy_job = NULL;
    return WaitForSingleObject(proxy_process, 5000) == WAIT_OBJECT_0 ? 0 : ERROR_BUSY;
}
#ifdef PH_CLAUDE_TAKEOVER
// One WFP snapshot per pass instead of thousands of cross-process lookups.
// Only count distinct, owned keys with the exact IDs installed by this run.
// Proxy-owner filters are verified separately. Recovery still reads by key.
static BOOL verify_image_snapshot(void) {
    const unsigned slots = image_count + component_count;
    unsigned remaining = slots * BASE_RULES;
    BYTE *seen = calloc(slots, sizeof(*seen));
    if (!seen)
        return FALSE;
    HANDLE cursor = NULL;
    DWORD error = FwpmFilterCreateEnumHandle0(engine, NULL, &cursor);
    while (!error && remaining) {
        if (!emergency && exit_alarm && cancel_scan()) {
            error = ERROR_CANCELLED;
            break;
        }
        FWPM_FILTER0 **page = NULL;
        UINT32 count = 0;
        error = FwpmFilterEnum0(engine, cursor, 512, &page, &count);
        for (UINT32 i = 0; !error && i < count; ++i) {
            FWPM_FILTER0 *f = page[i];
            if (!IsEqualGUID(&f->subLayerKey, &session_id))
                continue;
            UINT32 code = (f->filterKey.Data1 ^ session_id.Data1) - 0x50480000u;
            unsigned key_slot = code / 16u, rule = code % 16u;
            if (key_slot == MAX_IMAGES || rule >= BASE_RULES)
                continue;
            unsigned slot = key_slot - (key_slot > MAX_IMAGES);
            if (slot >= slots || !owned(f, slot, rule) || f->filterId != rule_ids(slot)[rule] ||
                (seen[slot] & (1u << rule))) {
                error = ERROR_INVALID_OWNER;
                break;
            }
            seen[slot] |= (BYTE)(1u << rule);
            --remaining;
        }
        if (page)
            FwpmFreeMemory0((void **)&page);
        if (count < 512)
            break;
    }
    if (cursor)
        FwpmFilterDestroyEnumHandle0(engine, cursor);
    free(seen);
    return !error && !remaining;
}
#endif

static BOOL verify_images(BOOL require_filter_ids) {
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user && require_filter_ids && component_count >= 512)
        return verify_image_snapshot();
#endif
    for (unsigned slot = 0; slot < image_count + component_count; ++slot) {
#ifdef PH_CLAUDE_TAKEOVER
        if (require_filter_ids && current_user && !emergency && exit_alarm && !(slot % 16) && cancel_scan())
            return FALSE;
#endif
        for (unsigned r = 0; r < BASE_RULES; ++r) {
            GUID key = image_rule_key(slot, r);
            FWPM_FILTER0 *f = NULL;
            if (FwpmFilterGetByKey0(engine, &key, &f))
                return FALSE;
            BOOL ok = owned(f, slot, r) &&
                      (!require_filter_ids || f->filterId == rule_ids(slot)[r]);
            FwpmFreeMemory0((void **)&f);
            if (!ok)
                return FALSE;
        }
    }
    return TRUE;
}
static BOOL verify_binding(BOOL require_filter_ids) {
    if (!verify_images(require_filter_ids))
        return FALSE;
    for (unsigned i = 0; user_identity && i < 8; ++i) {
        GUID key = key_for(MAX_IMAGES, i);
        FWPM_FILTER0 *f = NULL;
        if (FwpmFilterGetByKey0(engine, &key, &f))
            return FALSE;
        BOOL ok = proxy_filter_owned(i, f);
        FwpmFreeMemory0((void **)&f);
        if (!ok)
            return FALSE;
    }
    return TRUE;
}
static BOOL verify_filters(void) {
    ULONGLONG start = GetTickCount64();
    BOOL valid = verify_binding(TRUE);
    metrics.verify_ms = GetTickCount64() - start;
    return valid;
}
#ifdef PH_CLAUDE_TAKEOVER
// An existing block must still have the exact filter IDs we installed.
// Never silently repair a missing/replaced rule and then resume that Job.
static DWORD check_block_rules(BOOL remove) {
    DWORD error = 0;
    unsigned slots = image_count + component_count;
    for (unsigned i = 0; !error && i < slots; ++i)
        for (unsigned r = BASE_RULES; !error && r < rule_limit(); ++r) {
            GUID key = image_rule_key(i, r);
            FWPM_FILTER0 *filter = NULL;
            error = FwpmFilterGetByKey0(engine, &key, &filter);
            if (!error && (!owned(filter, i, r) || filter->filterId != rule_ids(i)[r]))
                error = ERROR_INVALID_OWNER;
            if (filter)
                FwpmFreeMemory0((void **)&filter);
            if (!error && remove)
                error = FwpmFilterDeleteByKey0(engine, &key);
        }
    return error;
}

static DWORD apply_takeover_block(void) {
    DWORD error = FwpmTransactionBegin0(engine, 0);
    if (error)
        return error;
    unsigned slots = image_count + component_count;
    for (unsigned i = 0; !error && i < slots; ++i)
        for (unsigned r = BASE_RULES; !error && r < rule_limit(); ++r) {
            FWPM_FILTER0 filter;
            FWPM_FILTER_CONDITION0 conditions[MAX_CONDITIONS];
            make_filter(i, r, &filter, conditions);
            error = FwpmFilterAdd0(engine, &filter, NULL, &rule_ids(i)[r]);
        }
    if (!error)
        error = FwpmTransactionCommit0(engine);
    if (error)
        FwpmTransactionAbort0(engine);
    else {
        installed += slots * (rule_limit() - BASE_RULES);
        emergency = TRUE;
    }
    return error;
}

static DWORD block_takeover(void) {
    ULONGLONG start = GetTickCount64();
    DWORD error = emergency ? check_block_rules(FALSE) : apply_takeover_block();
    if (error) {
        block_error = error;
        force_takeover_stop("blocking_not_confirmed");
    }
    metrics.block_ms = GetTickCount64() - start;
    return error;
}

static BOOL probe_confirmed(void);
static BOOL pending_probe;

static const char *network_change(DWORD proxy_pid) {
    if (WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT || listener_pid() != proxy_pid) {
        pending_probe = TRUE;
        return "proxy_unavailable";
    }
    if (!tun_ok(FALSE)) {
        pending_probe = TRUE;
        return "tun_route_changed";
    }
    return NULL;
}

// Keep the potentially lengthy WFP work outside exit_lock. The transaction
// still leaves every block in force until the final serialized commit.
static DWORD remove_takeover_block(DWORD proxy_pid, const char **deferred) {
    *deferred = NULL;
    DWORD error = FwpmTransactionBegin0(engine, 0);
    if (error)
        return error;
    if (!verify_filters())
        error = ERROR_INVALID_STATE;
    if (!error) {
        error = check_block_rules(TRUE);
        if (error)
            block_error = error;
    }
    if (!error) {
        *deferred = network_change(proxy_pid);
        if (!*deferred && WaitForSingleObject(takeover.job_changed, 0) != WAIT_TIMEOUT)
            *deferred = "takeover_rechecking";
    }
    if (!error && !*deferred) {
        AcquireSRWLockExclusive(&exit_lock);
        if (stop_requested() || !probe_confirmed()) {
            *deferred = "takeover_resume_exit_unverified";
        } else {
            error = FwpmTransactionCommit0(engine);
            if (!error) {
                installed -= (image_count + component_count) * (rule_limit() - BASE_RULES);
                emergency = FALSE;
                holding = FALSE;
                ResetEvent(exit_alarm);
            }
        }
        ReleaseSRWLockExclusive(&exit_lock);
    }
    if (error || *deferred) {
        DWORD abort_error = FwpmTransactionAbort0(engine);
        if (!error)
            error = abort_error;
    }
    return error;
}

static DWORD reject_external_takeover(HANDLE process) {
    BOOL member = FALSE;
    if (!IsProcessInJob(process, takeover.job, &member))
        return GetLastError();
    if (member)
        return 0;
    DWORD error = block_replacement(process);
    if (error) {
        block_error = error;
        force_takeover_stop("component_block_unconfirmed");
    }
    return error ? error : ERROR_INVALID_OWNER;
}

static const char *takeover_resume_health(DWORD *error) {
    if (stop_requested())
        return "user_stopped";
    if (system_dns_enabled && (!dns_watch || WaitForSingleObject(dns_watch, 0) != WAIT_TIMEOUT ||
                               SystemDNSVerify(&dns_guard)))
        return "dns_guard_failed";
    *error = ClaudeTakeoverHealth(&takeover);
    if (*error)
        return "component_check_failed";
    BOOL active;
    *error = ClaudeTakeoverFind(&takeover, FALSE, &active, reject_external_takeover);
    return *error ? "takeover_resume_identity_failed" : NULL;
}

static void require_new_probe(void) {
    AcquireSRWLockExclusive(&exit_lock);
    if (exit_health.forced_stop) {
        ReleaseSRWLockExclusive(&exit_lock);
        return;
    }
    holding = TRUE;
    ResetEvent(exit_alarm);
    ++probe_generation;
    ReleaseSRWLockExclusive(&exit_lock);
    SetEvent(probe_now);
}

static BOOL probe_confirmed(void) {
    return !exit_health.forced_stop && verified_generation == probe_generation && !exit_health.failures &&
           exit_health.fault == EXIT_HEALTHY &&
           GetTickCount64() - exit_health.last_check < EXIT_MAX_AGE_MS;
}

static const char *rebind_network(DWORD *proxy_pid) {
    // A successful probe during an outage cannot certify the restored route,
    // even if Windows reuses the interface LUID.
    if (WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT || listener_pid() != *proxy_pid) {
        pending_probe = TRUE;
        if (!require_tun || dedicated_proxy)
            return "proxy_unavailable";
        HANDLE next = verified_listener();
        if (!next)
            return "proxy_unavailable";
        CloseHandle(proxy_process);
        proxy_process = next;
        *proxy_pid = GetProcessId(next);
    }
    if (!tun_ok(FALSE)) {
        pending_probe = TRUE;
        if (!require_tun || !tun_ok(TRUE))
            return "tun_route_changed";
    }
    if (pending_probe) {
        require_new_probe();
        pending_probe = FALSE;
    }
    return NULL;
}

// Network readiness is recoverable. Loss of WFP protection or inability
// to confirm coverage under the emergency policy is terminal.
static const char *takeover_decision(const char *reason, BOOL rechecking) {
    const char *forced = exit_snapshot().forced_stop;
    if (forced || !reason)
        return forced;
    if (!strcmp(reason, "policy_changed") || !strcmp(reason, "dns_guard_failed") ||
        !strcmp(reason, "takeover_resume_policy_failed") || !strcmp(reason, "blocking_not_confirmed") ||
        !strcmp(reason, "exit_mismatch"))
        return force_takeover_stop(reason);
    if (rechecking && (!strcmp(reason, "component_coverage_failed") ||
                       !strcmp(reason, "component_limit_reached")))
        return force_takeover_stop("component_block_unconfirmed");
    return NULL;
}

static const char *resume_takeover(DWORD *proxy_pid, DWORD *error) {
    const char *forced = exit_snapshot().forced_stop;
    if (forced)
        return forced;
    *error = block_takeover();
    if (*error)
        return "blocking_not_confirmed";
    if (exit_thread && WaitForSingleObject(exit_thread, 0) == WAIT_OBJECT_0) {
        CloseHandle(exit_thread);
        exit_thread = NULL;
    }
    if (!exit_thread) {
        require_new_probe();
        exit_thread = CreateThread(NULL, 0, check_exits, NULL, 0, NULL);
        if (!exit_thread) {
            *error = GetLastError();
            return "exit_monitor_unavailable";
        }
    }
    *error = scan_components();
    if (*error)
        return *error == ERROR_CANCELLED && stop_requested() ? "user_stopped" : coverage_failure(*error);
    if (!verify_filters())
        return "takeover_resume_policy_failed";
    const char *reason = takeover_resume_health(error);
    if (reason)
        return reason;
    reason = rebind_network(proxy_pid);
    if (reason)
        return reason;
    if (WaitForSingleObject(takeover.root, 0) != WAIT_TIMEOUT) {
        HANDLE successor = NULL;
        *error = ClaudeTakeoverSuccessor(&takeover, &successor);
        if (*error) {
            component_error_at(takeover.failure_stage ? takeover.failure_stage : "successor_identity", *error);
            return "takeover_resume_identity_failed";
        }
        if (!successor)
            return "takeover_resume_not_found";
        CloseHandle(takeover.root);
        takeover.root = successor;
        takeover.root_pid = GetProcessId(successor);
        child_pid = takeover.root_pid;
        require_new_probe();
    }
    if (!exit_thread || WaitForSingleObject(exit_thread, 0) != WAIT_TIMEOUT)
        return "exit_monitor_unavailable";
    AcquireSRWLockShared(&exit_lock);
    BOOL ready = probe_confirmed();
    enum exit_fault fault = exit_health.fault;
    ReleaseSRWLockShared(&exit_lock);
    if (!ready)
        return fault == EXIT_MISMATCH ? "exit_mismatch" : "takeover_resume_exit_unverified";
    int event = blocked_event();
    if (event < 0)
        return "monitor_unavailable";
    if (event > 0) {
        // The original incident has already forced a block. Require a clean
        // interval and another fresh probe before returning to monitoring.
        GetSystemTimeAsFileTime(&began);
        require_new_probe();
        return "bypass_blocked";
    }
    reason = takeover_resume_health(error);
    if (reason)
        return reason;
    if (!ClaudeTakeoverCovered(&takeover, takeover.root) ||
        WaitForSingleObject(takeover.root, 0) != WAIT_TIMEOUT)
        return "takeover_resume_identity_failed";
    reason = network_change(*proxy_pid);
    if (reason)
        return reason;
    // A new helper may have started during the network and identity checks.
    // Cover it under the emergency policy before removing any blocks.
    if (WaitForSingleObject(takeover.job_changed, 0) == WAIT_OBJECT_0) {
        *error = scan_components();
        if (*error)
            return *error == ERROR_CANCELLED && stop_requested() ? "user_stopped" : coverage_failure(*error);
    }
    const char *deferred;
    *error = remove_takeover_block(*proxy_pid, &deferred);
    if (*error)
        return block_error ? "blocking_not_confirmed" : "takeover_resume_policy_failed";
    return deferred;
}

#endif
#ifdef PH_CLAUDE_MSIX
static DWORD recover_claude_registration(void) {
    BOOL registered;
    DWORD error = ClaudeMSIXRegistrationPresent(account.sid, &registered);
    if (error || !registered)
        return error;

    // Re-logon is only for package removal. Require the owned SID rules
    // and block every outbound connection before issuing a fresh secret.
    if (!verify_binding(FALSE))
        return ERROR_INVALID_OWNER;
    unsigned emergency_rules = 0;
    for (unsigned r = BASE_RULES; r < rule_limit(); ++r) {
        GUID key = key_for(0, r);
        FWPM_FILTER0 *filter = NULL;
        error = FwpmFilterGetByKey0(engine, &key, &filter);
        if (error == FWP_E_FILTER_NOT_FOUND)
            continue;
        if (error)
            return error;
        BOOL own = owned(filter, 0, r);
        FwpmFreeMemory0((void **)&filter);
        if (!own)
            return ERROR_INVALID_OWNER;
        ++emergency_rules;
    }
    if (emergency_rules == 0) {
        error = install(TRUE);
        if (error)
            return error;
    } else if (emergency_rules != rule_limit() - BASE_RULES) {
        return ERROR_INVALID_STATE;
    }
    if (!write_file(L"claude-recovery.json", "{\"outboundBlockedBeforeReLogon\":true}\n"))
        return ERROR_WRITE_FAULT;
    error = SessionAccountRecoverPassword(&account);
    if (!error)
        error = unregister_claude();
    if (!error)
        error = SessionAccountTerminate(&account);
    return error;
}
#endif
static BOOL acquire_lock(BOOL recover) {
    wchar_t path[1200];
    path_for(path, 1200, L"owner.lock");
    lock_file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                            recover ? OPEN_ALWAYS : CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    return lock_file != INVALID_HANDLE_VALUE;
}
static DWORD account_policy(BOOL recover) {
    DWORD error;
    PSID identity = account.sid;
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user) {
        wchar_t record[1200];
        path_for(record, ARRAYSIZE(record), L"takeover.bin");
        error = recover ? ClaudeTakeoverRead(&takeover, record)
                        : ClaudeTakeoverBind(&takeover, record, images[0], claude_package, parent);
        if (!error) {
            identity = takeover.identity.sid;
            app_ids[0] = &takeover.app_id;
        }
    } else
#endif
        error = recover ? SessionAccountLoad(&session_id, directory, &account)
                        : SessionAccountCreate(&session_id, directory, &account);
    if (error)
        return error;
    wchar_t *sid = NULL, sddl[256];
    DWORD length = 0;
    if (!ConvertSidToStringSidW(identity, &sid))
        return GetLastError();
    swprintf_s(sddl, 256, L"D:(A;;CC;;;%ls)", sid);
    LocalFree(sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &account_descriptor, &length))
        return GetLastError();
    account_security.data = account_descriptor;
    account_security.size = length;
    return 0;
}
static DWORD proxy_identity(BOOL recover) {
    wchar_t path[1200], image[1024] = {0}, sid_text[192] = {0};
    path_for(path, 1200, L"proxy-identity.txt");
    proxy_record = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, NULL,
        recover ? OPEN_EXISTING : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (proxy_record == INVALID_HANDLE_VALUE) {
        proxy_record = NULL;
        return GetLastError();
    }
    PSID sid = NULL;
    BYTE user[256];
    HANDLE token = NULL;
    DWORD size = 0;
    if (recover) {
        char bytes[4096] = {0};
        wchar_t data[2048];
        DWORD read = 0;
        if (GetFileSize(proxy_record, NULL) >= sizeof(bytes) ||
            !ReadFile(proxy_record, bytes, sizeof(bytes) - 1, &read, NULL) ||
            !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes, -1, data,
                                 2048))
            return ERROR_INVALID_DATA;
        unsigned port = 0;
        wchar_t extra[8] = {0};
        if (swscanf_s(data, L"PH-PROXY-1\n%191[^\n]\n%u\n%1023[^\n]\n%7s",
                      sid_text, (unsigned)_countof(sid_text), &port, image,
                      (unsigned)_countof(image), extra,
                      (unsigned)_countof(extra)) != 4 ||
            port != proxy_port || wcscmp(extra, L"END") ||
            !ConvertStringSidToSidW(sid_text, &sid))
            return ERROR_INVALID_DATA;
        // Canonical record validation, including complete byte length.
        wchar_t canonical[1600];
        char encoded[4096];
        swprintf_s(canonical, 1600, L"PH-PROXY-1\n%ls\n%u\n%ls\nEND\n",
                   sid_text, proxy_port, image);
        int n = WideCharToMultiByte(CP_UTF8, 0, canonical, -1, encoded,
                                    sizeof(encoded), NULL, NULL);
        if (n <= 0 || (DWORD)(n - 1) != read || memcmp(encoded, bytes, read)) {
            LocalFree(sid);
            return ERROR_INVALID_DATA;
        }
    } else {
        DWORD length = 1024;
        if (!OpenProcessToken(proxy_process, TOKEN_QUERY, &token) ||
            !GetTokenInformation(token, TokenUser, user, sizeof(user), &size) ||
            !QueryFullProcessImageNameW(proxy_process, 0, image, &length)) {
            DWORD e = GetLastError();
            if (token)
                CloseHandle(token);
            return e;
        }
        sid = ((TOKEN_USER *)user)->User.Sid;
        if (!CopySid(sizeof(proxy_sid), proxy_sid, sid)) {
            DWORD e = GetLastError();
            CloseHandle(token);
            return e;
        }
        wcscpy_s(proxy_image, ARRAYSIZE(proxy_image), image);
        wchar_t *text = NULL;
        if (!ConvertSidToStringSidW(sid, &text)) {
            CloseHandle(token);
            return GetLastError();
        }
        wcscpy_s(sid_text, 192, text);
        LocalFree(text);
        CloseHandle(token);
        wchar_t canonical[1600];
        char encoded[4096];
        swprintf_s(canonical, 1600, L"PH-PROXY-1\n%ls\n%u\n%ls\nEND\n",
                   sid_text, proxy_port, image);
        int n = WideCharToMultiByte(CP_UTF8, 0, canonical, -1, encoded,
                                    sizeof(encoded), NULL, NULL);
        DWORD written = 0;
        if (n <= 0 ||
            !WriteFile(proxy_record, encoded, (DWORD)n - 1, &written, NULL) ||
            written != (DWORD)n - 1 || !FlushFileBuffers(proxy_record))
            return ERROR_WRITE_FAULT;
    }
    wchar_t sddl[256];
    DWORD length = 0;
    swprintf_s(sddl, 256, L"D:(A;;CC;;;%ls)", sid_text);
    DWORD error = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                      sddl, SDDL_REVISION_1, &proxy_descriptor, &length)
                      ? 0
                      : GetLastError();
    if (!error) {
        proxy_security.data = proxy_descriptor;
        proxy_security.size = length;
        error = FwpmGetAppIdFromFileName0(image, &proxy_app);
    }
    if (recover && sid)
        LocalFree(sid);
    return error;
}
static int watch_dns(const wchar_t *pid_text, const wchar_t *created_text) {
    wchar_t *end = NULL;
    DWORD pid = wcstoul(pid_text, &end, 10);
    if (!pid || !end || *end || !system_dns_enabled || !user_identity)
        return 2;
    ULONGLONG born = _wcstoui64(created_text, &end, 10);
    if (!born || !end || *end)
        return 2;
    HANDLE supervisor = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                    FALSE, pid);
    wchar_t own[MAX_PATH];
    if (!supervisor || creation(supervisor) != born ||
        !GetModuleFileNameW(NULL, own, MAX_PATH) ||
        !same_image(supervisor, own)) {
        if (supervisor)
            CloseHandle(supervisor);
        return 3;
    }
    SESSION_ACCOUNT observed = {0};
    DWORD error;
    if (current_user)
        error = account_policy(TRUE);
    else {
        error = SessionAccountObserve(&session_id, directory, &observed);
        if (!error && !observed.created)
            error = ERROR_INVALID_OWNER;
    }
    HANDLE dns_engine = NULL;
    if (!error)
        error = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &dns_engine);
    if (!error)
        error = SystemDNSOpen(&dns_guard, dns_engine, &session_id, TRUE);
    if (!error)
        error = SystemDNSVerify(&dns_guard);
    char binding[96];
    sprintf_s(binding, sizeof(binding), "%lu %llu\n",
              GetCurrentProcessId(), creation(GetCurrentProcess()));
    if (!error && !write_file(L"dns-watch.ready", binding))
        error = ERROR_WRITE_FAULT;
    ULONGLONG disconnected = 0;
    while (!error) {
        DWORD parent_state = WaitForSingleObject(supervisor, 200);
        wchar_t stop[1200];
        path_for(stop, _countof(stop), L"dns-watch.stop");
        BOOL stopping = GetFileAttributesW(stop) != INVALID_FILE_ATTRIBUTES;
        if (parent_state == WAIT_FAILED) {
            error = GetLastError();
            break;
        }
        if (parent_state == WAIT_OBJECT_0) {
            // For temporary accounts, terminate the cached SID. For takeover,
            // allow the worker time to observe its broken guardian pipe.
            error = current_user ? ERROR_SUCCESS : SessionAccountTerminate(&observed);
            if (error)
                break;
            if (current_user && !disconnected)
                disconnected = GetTickCount64();
            stopping = TRUE;
        }
        if (stopping) {
            if (current_user ? !any_existing() : !SessionAccountAlive(&observed)) {
                error = SystemDNSRemove(&dns_guard);
                break;
            }
            if (disconnected) {
                if (GetTickCount64() - disconnected >= 5000) {
                    error = ERROR_BUSY;
                    break;
                }
                Sleep(100);
            }
        }
        error = SystemDNSVerify(&dns_guard);
    }
    write_file(L"dns-watch.state", error ? "cleanup_required\n" : "restored\n");
    SystemDNSClose(&dns_guard);
    if (dns_engine)
        FwpmEngineClose0(dns_engine);
    SessionAccountRelease(&observed);
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user)
        ClaudeTakeoverRelease(&takeover);
#endif
    if (account_descriptor)
        LocalFree(account_descriptor);
    CloseHandle(supervisor);
    return error ? 1 : 0;
}

static DWORD start_dns_watch(void) {
    wchar_t image[MAX_PATH], command[1600];
    if (!GetModuleFileNameW(NULL, image, MAX_PATH))
        return GetLastError();
    swprintf_s(command, _countof(command), L"\"%ls\" dns-watch \"%ls\" %lu %llu",
               image, directory, GetCurrentProcessId(), creation(GetCurrentProcess()));
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {0};
    if (!CreateProcessW(image, command, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &startup, &process))
        return GetLastError();
    CloseHandle(process.hThread);
    dns_watch = process.hProcess;
    char expected[96];
    sprintf_s(expected, sizeof(expected), "%lu %llu\n", process.dwProcessId,
              creation(dns_watch));
    for (unsigned i = 0; i < 100; ++i) {
        if (WaitForSingleObject(dns_watch, 0) != WAIT_TIMEOUT)
            return ERROR_PROCESS_ABORTED;
        wchar_t path[1200];
        path_for(path, _countof(path), L"dns-watch.ready");
        FILE *file = NULL;
        if (!_wfopen_s(&file, path, L"rb") && file) {
            char actual[96] = {0};
            size_t n = fread(actual, 1, sizeof(actual) - 1, file);
            fclose(file);
            if (n == strlen(expected) && !memcmp(actual, expected, n))
                return 0;
        }
        Sleep(50);
    }
    return ERROR_TIMEOUT;
}

static DWORD stop_dns_watch(void) {
    if (dns_watch) {
        if (!write_file(L"dns-watch.stop", "stop\n"))
            return ERROR_WRITE_FAULT;
        DWORD waited = WaitForSingleObject(dns_watch, 10000);
        if (waited == WAIT_TIMEOUT)
            return ERROR_TIMEOUT;
        if (waited != WAIT_OBJECT_0)
            return GetLastError();
        DWORD code = 0;
        if (!GetExitCodeProcess(dns_watch, &code))
            return GetLastError();
        // A failed watcher may leave owned rules. The caller has already
        // confirmed the session account has no processes before this fallback.
    }
    return SystemDNSRemove(&dns_guard);
}

int wmain(int argc, wchar_t **argv) {
#ifdef PH_CLAUDE_MSIX_GUEST
    wchar_t own[MAX_PATH], guest_marker[32];
    DWORD own_length = GetModuleFileNameW(NULL, own, ARRAYSIZE(own));
    DWORD marker_length = GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", guest_marker, ARRAYSIZE(guest_marker));
    if (!own_length || own_length >= ARRAYSIZE(own) || _wcsicmp(own, L"C:\\P0Lab\\guardian.exe") ||
        !marker_length || marker_length >= ARRAYSIZE(guest_marker) || wcscmp(guest_marker, L"offline-lab"))
        return 2;
#endif
#ifdef PH_CLAUDE_TAKEOVER
    if (argc == 3 && !wcscmp(argv[1], L"claude-takeover-worker")) {
        if (!read_request(argv[2], TRUE) || !current_user)
            return ERROR_INVALID_PARAMETER;
        takeover.image = images[0];
        takeover.package = claude_package;
        DWORD error = ClaudeTakeoverWorker(&takeover, directory, parent_pid, proxy_port);
        ClaudeTakeoverRelease(&takeover);
        return (int)error;
    }
#endif
#ifdef PH_CLAUDE_MSIX
    if (argc == 2 && !wcscmp(argv[1], L"claude-image")) {
        wchar_t image[1024];
        char utf8[4096];
        if (!ClaudeMSIXFindImage(image, ARRAYSIZE(image)) ||
            !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, image, -1, utf8, sizeof(utf8), NULL, NULL))
            return 1;
        puts(utf8);
        return 0;
    }
    if (argc == 5 && !wcscmp(argv[1], L"claude-msix-launch")) {
        GUID id;
        wchar_t username[256], expected[32];
        DWORD size = ARRAYSIZE(username);
        if (!parse_proxy_port(argv[3], &proxy_port) || FAILED(CLSIDFromString(argv[4], &id)) ||
            !GetUserNameW(username, &size))
            return 2;
        SessionAccountName(&id, expected);
        if (_wcsicmp(username, expected))
            return 2;
        ExitProcess(ClaudeMSIXLaunch(argv[2], proxy_port));
    }
#endif
    if (argc == 5 && !wcscmp(argv[1], L"dns-watch")) {
        if (!read_request(argv[2], FALSE))
            return 3;
        return watch_dns(argv[3], argv[4]);
    }
    if ((argc == 2 || argc == 3) && !wcscmp(argv[1], L"proxy-owner")) {
        proxy_port = DEFAULT_PROXY_PORT;
        if (argc == 3 && !parse_proxy_port(argv[2], &proxy_port))
            return 2;
        DWORD pid = 0;
        ULONGLONG born = 0;
        if (!v2rayn_owner(&pid, &born))
            return 1;
        printf("{\"pid\":%lu,\"created\":%llu,\"port\":%u}\n", pid, born, proxy_port);
        return 0;
    }
    if ((argc == 2 || argc == 3) && !wcscmp(argv[1], L"check")) {
        proxy_port = DEFAULT_PROXY_PORT;
        if (argc == 3 && !parse_proxy_port(argv[2], &proxy_port))
            return 2;
        DWORD pid = 0;
        ULONGLONG born = 0;
        BOOL recognized = v2rayn_owner(&pid, &born);
        struct exit_report report = {0};
        BOOL observed = recognized &&
            !query_exit(observed_exit, &report,
                        GetTickCount64() + EXIT_ATTEMPT_MS * ARRAYSIZE(exit_endpoints));
        BOOL tun_ready = tun_ok(TRUE);
        printf("{\"systemChanged\":false,\"recognizedListener\":%s,"
               "\"proxyListenerPid\":%lu,\"proxyPort\":%u,\"exitVerified\":false,"
               "\"proxyExit\":\"%s\",\"tunReady\":%s,\"tunIndex\":%lu}\n",
               recognized ? "true" : "false", pid, proxy_port,
               observed ? observed_exit : "", tun_ready ? "true" : "false", tun_index);
        return observed ? 0 : 1;
    }
    if (argc != 3 ||
        (wcscmp(argv[1], L"start") && wcscmp(argv[1], L"recover") &&
         wcscmp(argv[1], L"inspect") && wcscmp(argv[1], L"fault-policy") &&
         wcscmp(argv[1], L"fault-monitor")))
        return 2;
    if (!read_request(argv[2], !wcscmp(argv[1], L"start")))
        return 3;
    if (!wcscmp(argv[1], L"fault-policy") ||
        !wcscmp(argv[1], L"fault-monitor")) {
        wchar_t cwd[MAX_PATH], marker[32], image[MAX_PATH];
        if (!GetCurrentDirectoryW(MAX_PATH, cwd) ||
            _wcsicmp(cwd, L"C:\\P0Lab") ||
            !GetEnvironmentVariableW(L"PROXY_HARBOR_P0_GUEST", marker, 32) ||
            wcscmp(marker, L"offline-lab") ||
            !GetModuleFileNameW(NULL, image, MAX_PATH) ||
            _wcsicmp(image,
                     L"C:\\P0Lab\\.local\\p0\\bin\\proxy-harbor-guardian.exe"))
            return 2;
        HANDLE e = NULL;
        DWORD error = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e);
        if (!error && !wcscmp(argv[1], L"fault-monitor")) {
            FWP_VALUE0 off = {0};
            off.type = FWP_UINT32;
            error =
                FwpmEngineSetOption0(e, FWPM_ENGINE_COLLECT_NET_EVENTS, &off);
        } else if (!error) {
            GUID key = key_for(0, 5);
            FWPM_FILTER0 *f = NULL;
            error = FwpmFilterGetByKey0(e, &key, &f);
            if (!error &&
                (!IsEqualGUID(&f->subLayerKey, &session_id) ||
                 !f->displayData.name || wcscmp(f->displayData.name, owner) ||
                 f->providerData.size != sizeof(session_id) ||
                 !f->providerData.data ||
                 memcmp(f->providerData.data, &session_id, sizeof(session_id))))
                error = ERROR_INVALID_OWNER;
            if (f)
                FwpmFreeMemory0((void **)&f);
            if (!error)
                error = FwpmFilterDeleteByKey0(e, &key);
        }
        if (e)
            FwpmEngineClose0(e);
        return error ? 1 : 0;
    }
    if (!wcscmp(argv[1], L"inspect")) {
        HANDLE read_engine = NULL;
        DWORD e =
            FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &read_engine);
        unsigned count = 0;
        if (!e && current_user)
            e = load_components();
        if (!e)
            for (unsigned i = 0; i < image_count + component_count; ++i)
                for (unsigned r = 0; r < rule_limit(); ++r) {
                    GUID key = image_rule_key(i, r);
                    FWPM_FILTER0 *f = NULL;
                    DWORD found = FwpmFilterGetByKey0(read_engine, &key, &f);
                    if (!found) {
                        ++count;
                        FwpmFreeMemory0((void **)&f);
                    } else if (found != FWP_E_FILTER_NOT_FOUND)
                        e = found;
                }
        for (unsigned i = 0; !e && user_identity && i < 8; ++i) {
            GUID key = key_for(MAX_IMAGES, i);
            FWPM_FILTER0 *f = NULL;
            DWORD found = FwpmFilterGetByKey0(read_engine, &key, &f);
            if (!found) {
                ++count;
                FwpmFreeMemory0((void **)&f);
            } else if (found != FWP_E_FILTER_NOT_FOUND)
                e = found;
        }
        if (!e && system_dns_enabled) {
            SYSTEM_DNS_GUARD dns = {0};
            e = SystemDNSOpen(&dns, read_engine, &session_id, TRUE);
            count += dns.count;
            SystemDNSClose(&dns);
        }
        free_components();
        if (read_engine)
            FwpmEngineClose0(read_engine);
        printf("{\"windowsError\":%lu,\"rulesPresent\":%u,\"systemChanged\":"
               "false}\n",
               e, count);
        return e ? 1 : 0;
    }
    BOOL recover = !wcscmp(argv[1], L"recover");
    const char *reason = "preflight_failed";
    BOOL running = FALSE, clean = FALSE, isolation_shutdown_failed = FALSE;
    if (!acquire_lock(recover))
        return 4;
    HANDLE mutex =
        CreateMutexW(NULL, FALSE, L"Global\\ProxyHarborManagedSessionV1");
    DWORD waited = mutex ? WaitForSingleObject(mutex, 0) : WAIT_FAILED;
    if (waited != WAIT_OBJECT_0 && waited != WAIT_ABANDONED) {
        if (!recover) {
            error_code = ERROR_BUSY;
            status("failed", "another_session_active");
            wchar_t path[1200];
            path_for(path, 1200, L"owner.lock");
            CloseHandle(lock_file);
            DeleteFileW(path);
        } else
            CloseHandle(lock_file);
        if (mutex)
            CloseHandle(mutex);
        return 4;
    }
    status("preparing", "checking_proxy");
    error_code = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &engine);
    if (error_code)
        goto finish;
    if (system_dns_enabled) {
        error_code = SystemDNSOpen(&dns_guard, engine, &session_id, TRUE);
        if (error_code)
            goto finish;
    }
    for (unsigned i = 0; !user_identity && i < image_count; ++i) {
        error_code = FwpmGetAppIdFromFileName0(images[i], &app_ids[i]);
        if (error_code)
            goto finish;
    }
    if (recover) {
        if (current_user) {
            error_code = load_components();
            if (error_code) {
                reason = "component_recovery_unverified";
                goto finish;
            }
        }
        for (unsigned i = 0; i < image_count + component_count; ++i)
            for (unsigned r = 0; r < rule_limit(); ++r) {
                GUID key = image_rule_key(i, r);
                FWPM_FILTER0 *f = NULL;
                DWORD found = FwpmFilterGetByKey0(engine, &key, &f);
                if (!found) {
                    ++installed;
                    FwpmFreeMemory0((void **)&f);
                } else if (found != FWP_E_FILTER_NOT_FOUND) {
                    error_code = found;
                    goto finish;
                }
            }
        for (unsigned i = 0; user_identity && i < 8; ++i) {
            GUID key = key_for(MAX_IMAGES, i);
            FWPM_FILTER0 *f = NULL;
            DWORD found = FwpmFilterGetByKey0(engine, &key, &f);
            if (!found) {
                ++installed;
                FwpmFreeMemory0((void **)&f);
            } else if (found != FWP_E_FILTER_NOT_FOUND) {
                error_code = found;
                goto finish;
            }
        }
    }
    if (user_identity && recover) {
        // An interrupted start can have no identities yet. Only accept missing
        // records once their policy namespace and unjournaled user are absent.
        FWPM_SUBLAYER0 *layer = NULL;
        DWORD found = FwpmSubLayerGetByKey0(engine, &session_id, &layer);
        if (layer)
            FwpmFreeMemory0((void **)&layer);
        if (found && found != FWP_E_SUBLAYER_NOT_FOUND) {
            error_code = found;
            goto finish;
        }
        BOOL empty = !installed && found == FWP_E_SUBLAYER_NOT_FOUND;
        error_code = proxy_identity(TRUE);
        if (empty && error_code == ERROR_FILE_NOT_FOUND)
            error_code = 0;
        if (!error_code) {
            error_code = account_policy(TRUE);
            if (empty && error_code == ERROR_FILE_NOT_FOUND && !current_user)
                error_code =
                    SessionAccountConfirmAbsent(&session_id, directory);
            if (empty && error_code == ERROR_FILE_NOT_FOUND && current_user)
                error_code = 0;
        }
        if (error_code)
            goto finish;
    }
    if ((!current_user || recover) && (!current_user || (app_ids[0] || installed)) && any_existing()) {
        error_code = ERROR_BUSY;
        reason = current_user ? "takeover_recovery_waiting" : "application_already_running";
        goto finish;
    }
    if (recover) {
        reason = "recovered";
        if (dedicated_proxy) {
            HANDLE worker = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                        FALSE, expected_proxy_pid);
            ULONGLONG born = worker ? creation(worker) : 0;
            if ((!worker && GetLastError() != ERROR_INVALID_PARAMETER) ||
                (worker && (!born || (born == expected_proxy_created &&
                 WaitForSingleObject(worker, 0) != WAIT_OBJECT_0)))) {
                error_code = ERROR_BUSY;
                reason = "proxy_shutdown_pending";
            }
            if (worker)
                CloseHandle(worker);
            if (error_code)
                goto finish;
        }
        error_code = load_events_previous();
        if (!error_code && current_user) {
            error_code = verify_retired_components();
            if (error_code) {
                reason = "component_recovery_unverified";
                goto finish;
            }
        }
#ifdef PH_CLAUDE_TAKEOVER
        if (!error_code && current_user && installed && cowork_index != UINT_MAX) {
            // An untrusted recovery file alone cannot authorize a service stop.
            if (!verify_binding(FALSE))
                error_code = ERROR_INVALID_OWNER;
            else if (!ClaudeMSIXInstalledImage(images[0], claude_package)) {
                // An update may have replaced the service. Never control the
                // replacement when retiring the old package's verified rules.
                error_code = cowork_residual(cowork_path);
            }
            else
                error_code = cowork_finish(TRUE);
            if (error_code) {
                reason = "cowork_stop_pending";
                goto finish;
            }
        }
#endif
#ifdef PH_CLAUDE_MSIX
        if (!error_code && claude_msix && account.created) {
            error_code = recover_claude_registration();
            if (error_code)
                reason = "package_cleanup_pending";
        }
#endif
        if (!error_code && user_identity && !current_user)
            error_code = SessionAccountRetire(&account);
        if (!error_code && system_dns_enabled)
            error_code = SystemDNSRemove(&dns_guard);
        if (!error_code && current_user && (app_ids[0] || installed) && any_existing()) {
            error_code = ERROR_BUSY;
            reason = "takeover_recovery_waiting";
        }
        if (!error_code)
            error_code = remove_owned();
        if (!error_code && user_identity && !current_user)
            error_code = SessionAccountForget(&account);
        clean = error_code == 0;
        goto finish;
    }
    if (!parent_valid()) {
        error_code = ERROR_INVALID_OWNER;
        reason = "parent_identity_changed";
        goto finish;
    }
    if (!tun_ok(TRUE)) {
        error_code = ERROR_NETWORK_UNREACHABLE;
        reason = "tun_not_ready";
        goto finish;
    }
    DWORD proxy_pid = listener_pid();
    proxy_process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION |
                                    (dedicated_proxy ? PROCESS_SET_QUOTA | PROCESS_TERMINATE : 0),
                                FALSE, proxy_pid);
    if (!proxy_process) {
        error_code = GetLastError();
        reason = "proxy_unavailable";
        goto finish;
    }
    if (expected_proxy_pid &&
        (proxy_pid != expected_proxy_pid ||
         creation(proxy_process) != expected_proxy_created)) {
        error_code = ERROR_INVALID_OWNER;
        reason = "proxy_owner_changed";
        goto finish;
    }
    if (desktop_client && require_tun) {
        DWORD core_pid = 0;
        ULONGLONG core_created = 0;
        if (!v2rayn_owner(&core_pid, &core_created) ||
            core_pid != expected_proxy_pid || core_created != expected_proxy_created) {
            error_code = ERROR_INVALID_OWNER;
            reason = "proxy_owner_changed";
            goto finish;
        }
    }
    if (dedicated_proxy) {
        error_code = contain_proxy();
        if (error_code) {
            reason = "proxy_containment_failed";
            goto finish;
        }
    }
    if (user_identity) {
        error_code = proxy_identity(FALSE);
        if (error_code)
            goto finish;
    }
    if (!lab && !user_identity) {
        tun_process = named_process(L"sing-box.exe");
        if (!tun_process) {
            error_code = ERROR_INVALID_OWNER;
            reason = "tun_process_unconfirmed";
            goto finish;
        }
    }
    if (!exit_ok(TRUE, &error_code)) {
        reason = exit_snapshot().fault == EXIT_MISMATCH ? "exit_mismatch_before_launch" : "exit_not_verified";
        goto finish;
    }
    if (user_identity) {
        error_code = account_policy(FALSE);
        if (!error_code && !lab && !desktop_client)
            error_code = SessionAccountBrowserPolicy(&account, proxy_port);
        if (error_code)
            goto finish;
    }
    error_code = install(FALSE);
    if (error_code)
        goto finish;
    if (isolated && !verify_filters()) {
        error_code = ERROR_INVALID_STATE;
        reason = "policy_changed";
        goto finish;
    }
    if (system_dns_enabled) {
        error_code = SystemDNSInstall(&dns_guard);
        if (!error_code)
            error_code = start_dns_watch();
        if (error_code) {
            reason = "dns_guard_failed";
            goto finish;
        }
    }
    error_code = current_user ? ERROR_SUCCESS : events_begin();
    if (error_code)
        goto finish;
    if (!current_user) {
        job = CreateJobObjectW(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                             &limits, sizeof(limits))) {
            error_code = GetLastError();
            goto finish;
        }
    }
    stop_checks = CreateEventW(NULL, TRUE, FALSE, NULL);
    exit_alarm = CreateEventW(NULL, TRUE, FALSE, NULL);
    probe_now = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!stop_checks || !exit_alarm || !probe_now) {
        error_code = ERROR_NO_SYSTEM_RESOURCES;
        goto finish;
    }
    exit_thread = CreateThread(NULL, 0, check_exits, NULL, 0, NULL);
    if (!exit_thread) {
        error_code = GetLastError();
        goto finish;
    }
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user) {
        reason = "takeover_launch_failed";
        error_code = ClaudeTakeoverPrepare(&takeover, directory, proxy_port);
        if (!error_code && (!verify_filters() || stop_requested() || exit_stop_reason() || !tun_ok(FALSE) ||
                            WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT ||
                            WaitForSingleObject(parent, 0) != WAIT_TIMEOUT || listener_pid() != proxy_pid)) {
            error_code = ERROR_INVALID_STATE;
        }
        if (!error_code) {
            BOOL active;
            reason = "takeover_restart_failed";
            status("preparing", "taking_over");
            error_code = ClaudeTakeoverFind(&takeover, TRUE, &active, NULL);
            if (!error_code && (any_existing() || stop_requested() || exit_stop_reason() || !verify_filters()))
                error_code = ERROR_BUSY;
        }
        if (!error_code) {
            reason = "takeover_launch_failed";
            error_code = events_begin();
        }
        if (!error_code) {
            AcquireSRWLockExclusive(&exit_lock);
            if (!takeover.job || exit_health.forced_stop || exit_health.fault != EXIT_HEALTHY)
                error_code = ERROR_INVALID_STATE;
            else
                armed_job = takeover.job;
            ReleaseSRWLockExclusive(&exit_lock);
        }
        if (!error_code)
            error_code = ClaudeTakeoverResume(&takeover);
        if (!error_code)
            child_pid = takeover.root_pid;
    } else
#endif
        error_code = launch();
    if (error_code) {
        const char *fault = exit_stop_reason();
        if (fault)
            reason = fault;
        else if (isolated)
            reason = "isolated_launch_failed";
        goto finish;
    }
    running = TRUE;
    ULONGLONG next_verify = 0;
#ifdef PH_CLAUDE_TAKEOVER
monitor_session:
#endif
    reason = "application_exited";
    status("monitoring", "proxy_only");
    while (active_processes()) {
        const char *fault = exit_stop_reason();
        if (fault) {
            reason = fault;
            break;
        }
        if (stop_requested()) {
            reason = "user_stopped";
            break;
        }
        if (current_user && GetTickCount64() >= component_scan_due) {
            // Notifications accelerate discovery; a timer covers missed events.
            DWORD coverage = scan_components();
            if (coverage) {
                const char *alarm = exit_stop_reason();
                if (coverage == ERROR_CANCELLED && (stop_requested() || alarm)) {
                    reason = alarm ? alarm : "user_stopped";
                    break;
                }
                error_code = coverage;
                reason = coverage_failure(coverage);
                break;
            }
            component_scan_due = GetTickCount64() + 2000;
        }
        if (!current_user && WaitForSingleObject(parent, 0) != WAIT_TIMEOUT) {
            reason = "desktop_exited";
            break;
        }
        if (system_dns_enabled &&
            (!dns_watch || WaitForSingleObject(dns_watch, 0) != WAIT_TIMEOUT ||
             SystemDNSVerify(&dns_guard))) {
            reason = "dns_guard_failed";
            break;
        }
        if (current_user && WaitForSingleObject(exit_thread, 0) != WAIT_TIMEOUT) {
            reason = "exit_monitor_unavailable";
            break;
        }
        if (WaitForSingleObject(proxy_process, 0) != WAIT_TIMEOUT ||
            listener_pid() != proxy_pid) {
            reason = "proxy_unavailable";
            break;
        }
        if (tun_process &&
            WaitForSingleObject(tun_process, 0) != WAIT_TIMEOUT) {
            reason = "tun_process_exited";
            break;
        }
        if (!tun_ok(FALSE)) {
            reason = "tun_route_changed";
            break;
        }
        DWORD component_error = check_components();
        if (component_error) {
            reason = component_error == ERROR_INVALID_OWNER
                         ? "unlisted_component" : "component_check_failed";
            break;
        }
        int event = blocked_event();
        if (event) {
            reason = event > 0 ? "bypass_blocked" : "monitor_unavailable";
            break;
        }
        if (user_identity && !current_user) {
            DWORD audit = SessionCheckTCPPath(job, proxy_port, &unexpected_peer);
            if (audit) {
                reason = unexpected_peer.pid ? "unexpected_tcp_peer" : "tcp_audit_unavailable";
                break;
            }
        }
        ULONGLONG now = GetTickCount64();
        if (now >= next_verify) {
            if (user_identity && !lab && !desktop_client &&
                !SessionAccountBrowserPolicyValid(&account, proxy_port)) {
                reason = "browser_policy_changed";
                break;
            }
            if (!verify_filters()) {
                const char *alarm = exit_stop_reason();
                reason = alarm ? alarm : stop_requested() ? "user_stopped" : "policy_changed";
                break;
            }
            next_verify = now + 1000;
            status("monitoring", "proxy_only");
        }
        HANDLE signals[3] = {exit_alarm};
        DWORD signal_count = 1;
#ifdef PH_CLAUDE_TAKEOVER
        if (current_user) {
            signals[signal_count++] = takeover.root;
            signals[signal_count++] = takeover.job_changed;
        }
#endif
        DWORD wake = WaitForMultipleObjects(signal_count, signals, FALSE, 200);
        if (wake == WAIT_FAILED) {
            reason = "monitor_unavailable";
            break;
        }
#ifdef PH_CLAUDE_TAKEOVER
        if (current_user && wake == WAIT_OBJECT_0 + 2)
            component_scan_due = 0;
#endif
    }
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user) {
        const char *forced = takeover_decision(reason, FALSE);
        if (forced) {
            reason = forced;
            error_code = 0;
            goto finish;
        }
        if (stop_requested() || !strcmp(reason, "user_stopped")) {
            reason = "user_stopped";
            goto finish;
        }
        error_code = block_takeover();
        if (error_code) {
            reason = "blocking_not_confirmed";
            goto finish;
        }
        require_new_probe();
        status("holding", "takeover_rechecking");
        while (!stop_requested()) {
            forced = exit_snapshot().forced_stop;
            if (forced) {
                reason = forced;
                error_code = 0;
                goto finish;
            }
            if (takeover_empty()) {
                reason = "application_exited";
                error_code = 0;
                goto finish;
            }
            reason = resume_takeover(&proxy_pid, &error_code);
            forced = takeover_decision(reason, TRUE);
            if (forced) {
                reason = forced;
                error_code = 0;
                goto finish;
            }
            if (!reason) {
                next_verify = 0;
                component_scan_due = 0;
                goto monitor_session;
            }
            if (!strcmp(reason, "user_stopped"))
                break;
            status("holding", reason);
            HANDLE waits[] = {exit_alarm, takeover.job_changed};
            if (WaitForMultipleObjects(ARRAYSIZE(waits), waits, FALSE, 1000) == WAIT_FAILED) {
                block_error = GetLastError();
                reason = force_takeover_stop("blocking_not_confirmed");
                goto finish;
            }
        }
        reason = "user_stopped";
        error_code = 0;
    }
#endif
finish:
    if (stop_checks)
        SetEvent(stop_checks);
    if (isolated && !recover) {
        DWORD block = installed ? install(TRUE) : 0;
        DWORD closed = dedicated_proxy ? stop_proxy() : 0;
        if (installed)
            status("blocking", reason);
        if (block || closed) {
            error_code = block ? block : closed;
            reason = block ? "blocking_not_confirmed" : "proxy_shutdown_pending";
            isolation_shutdown_failed = TRUE;
        }
    }
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user && !running && !recover && error_code) {
        char report[224];
        sprintf_s(report, sizeof(report), "{\"reason\":\"%s\",\"error\":%lu,\"workerError\":%lu,\"stage\":\"%s\"}\n",
                  reason, error_code, takeover.launcher ? ClaudeTakeoverHealth(&takeover) : 0,
                  takeover.prepare_stage ? takeover.prepare_stage : "");
        write_file(L"takeover-start-error.json", report);
    }
    if (current_user && takeover.launcher) {
        if (running) {
            if (installed && !emergency && !block_error)
                block_takeover();
            const char *forced = exit_snapshot().forced_stop;
            if (forced)
                reason = forced;
            status("blocking", reason);
            // Always close the launcher pipe and confirm Job exit, even
            // when the emergency transaction or direct termination failed.
            DWORD e = ClaudeTakeoverStop(&takeover);
            cowork_stop_error = cowork_finish(TRUE);
            if (e || block_error) {
                error_code = e ? e : block_error;
                status("cleanup_required", e ? "takeover_exit_unconfirmed" : "blocking_not_confirmed");
                goto release;
            }
        }
        AcquireSRWLockExclusive(&exit_lock);
        armed_job = NULL;
        ReleaseSRWLockExclusive(&exit_lock);
        ClaudeTakeoverRelease(&takeover);
        if (running) {
            takeover.root_pid = 0;
            DWORD check_error;
            const char *pending = confirm_takeover_exit(TAKEOVER_EXIT_QUIET_MS, &check_error);
            if (pending) {
                error_code = check_error;
                status("cleanup_required", pending);
                goto release;
            }
        }
    }
#endif
    if (job && active_processes()) {
        if (!isolated && engine && installed && !emergency) {
            DWORD e = install(TRUE);
            if (e && !error_code)
                error_code = e;
        }
        BOOL killed = TerminateJobObject(job, 1);
        status("blocking", reason);
        for (int i = 0; killed && i < 50 && active_processes(); ++i)
            Sleep(100);
        if (!killed || active_processes()) {
            error_code = ERROR_BUSY;
            status("cleanup_required", "termination_not_confirmed");
            goto release;
        }
    }
    if (user_identity && !recover && account.created && job) {
        if (!isolated && installed && !emergency && SessionAccountAlive(&account)) {
            DWORD e = install(TRUE);
            if (e) {
                error_code = e;
                status("cleanup_required", "blocking_not_confirmed");
                goto release;
            }
            status("blocking", reason);
        }
        DWORD e = SessionAccountTerminate(&account);
        if (e) {
            error_code = e;
            status("cleanup_required", "sid_termination_pending");
            goto release;
        }
#ifdef PH_CLAUDE_MSIX
        if (claude_msix) {
            char report[128];
            sprintf_s(report, sizeof(report), "{\"reason\":\"%s\",\"error\":%lu}\n", reason, error_code);
            write_file(L"claude-stop.json", report);
            fputs(report, stdout);
            fflush(stdout);
            e = unregister_claude();
            if (e) {
                error_code = e;
                status("cleanup_required", "package_cleanup_pending");
                goto release;
            }
            // Removing the package logs the temporary account on again.
            // Recheck its full process set before retiring the profile.
            e = SessionAccountTerminate(&account);
            if (e) {
                error_code = e;
                status("cleanup_required", "sid_termination_pending");
                goto release;
            }
        }
#endif
        e = SessionAccountRetire(&account);
        if (e) {
            error_code = e;
            status("cleanup_required", "identity_cleanup_pending");
            goto release;
        }
    }
    if (isolation_shutdown_failed) {
        status("cleanup_required", reason);
        goto release;
    }
    DWORD dns_stop_error = 0;
    if (system_dns_enabled && !recover && dns_guard.count) {
#ifdef PH_CLAUDE_TAKEOVER
        if (current_user && !running && app_ids[0] && any_existing()) {
            error_code = ERROR_BUSY;
            status("cleanup_required", "takeover_application_still_running");
            goto release;
        }
#endif
        if (user_identity && account.created && SessionAccountAlive(&account)) {
            error_code = ERROR_BUSY;
            status("cleanup_required", "dns_restore_pending");
            goto release;
        }
        dns_stop_error = stop_dns_watch();
    }
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user && running) {
        DWORD check_error;
        const char *pending = confirm_takeover_exit(0, &check_error);
        if (pending) {
            error_code = check_error;
            status("cleanup_required", pending);
            goto release;
        }
        // Recheck after the quiet period. A service restart gets one more
        // verified stop. Never turn a service warning into a Claude lockout.
        cowork_stop_error = cowork_finish(FALSE);
        if (cowork_stop_error == ERROR_BUSY || cowork_stop_error == ERROR_RETRY)
            cowork_stop_error = cowork_finish(TRUE);
    }
#endif
    if (dns_stop_error) {
        error_code = dns_stop_error;
        status("cleanup_required", "dns_restore_pending");
        goto release;
    }
    if (engine && installed && !recover) {
        DWORD e = remove_owned();
        if (e)
            error_code = e;
        else
            clean = TRUE;
    }
    if (user_identity && !recover && !installed && account.record_lock) {
        DWORD e = SessionAccountDelete(&account);
        if (e) {
            error_code = e;
            clean = FALSE;
        }
    }
    if (events_saved && (!recover || !error_code)) {
        if (!events_restore()) {
            error_code = ERROR_WRITE_FAULT;
            clean = FALSE;
            diagnostics_pending = TRUE;
        } else if (!installed) {
            wchar_t path[1200];
            path_for(path, 1200, L"events.previous");
            if (!DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND) {
                error_code = GetLastError();
                diagnostics_pending = TRUE;
            }
        }
    }
    if (proxy_record && !installed && (!recover || !error_code) &&
        (!account.created || clean)) {
        FILE_DISPOSITION_INFO disposition = {TRUE};
        if (!SetFileInformationByHandle(proxy_record, FileDispositionInfo,
                                        &disposition, sizeof(disposition))) {
            error_code = GetLastError();
            diagnostics_pending = TRUE;
        }
    }
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user && !installed && !dns_guard.count && (!recover || !error_code)) {
        ClaudeTakeoverRelease(&takeover);
        wchar_t record[1200];
        path_for(record, ARRAYSIZE(record), L"takeover.bin");
        if (!DeleteFileW(record) && GetLastError() != ERROR_FILE_NOT_FOUND) {
            error_code = GetLastError();
            diagnostics_pending = TRUE;
        }
    }
#endif
    if (installed || dns_guard.count || diagnostics_pending || (!clean && running) ||
        (recover && error_code) || account.created)
        status("cleanup_required", reason);
    else
        status(error_code ? "failed" : "stopped", reason);
release:
#ifdef PH_CLAUDE_TAKEOVER
    if (current_user) {
        AcquireSRWLockExclusive(&exit_lock);
        armed_job = NULL;
        ReleaseSRWLockExclusive(&exit_lock);
        ClaudeTakeoverRelease(&takeover);
    }
#endif
    if (exit_thread) {
        WaitForSingleObject(exit_thread, INFINITE);
        CloseHandle(exit_thread);
    }
    if (exit_alarm)
        CloseHandle(exit_alarm);
    if (probe_now)
        CloseHandle(probe_now);
    if (stop_checks)
        CloseHandle(stop_checks);
    if (job)
        CloseHandle(job);
    if (proxy_process)
        CloseHandle(proxy_process);
    if (tun_process)
        CloseHandle(tun_process);
    if (parent)
        CloseHandle(parent);
    if (dns_watch)
        CloseHandle(dns_watch);
    SystemDNSClose(&dns_guard);
    for (unsigned i = 0; i < image_count; ++i)
        if (app_ids[i] && !current_user)
            FwpmFreeMemory0((void **)&app_ids[i]);
    free_components();
    if (engine)
        FwpmEngineClose0(engine);
    if (proxy_record)
        CloseHandle(proxy_record);
    if (proxy_app)
        FwpmFreeMemory0((void **)&proxy_app);
    if (proxy_descriptor)
        LocalFree(proxy_descriptor);
    SessionAccountRelease(&account);
    if (account_descriptor)
        LocalFree(account_descriptor);
    if (lock_file && lock_file != INVALID_HANDLE_VALUE) {
        CloseHandle(lock_file);
        if (!installed) {
            wchar_t p[1200];
            path_for(p, 1200, L"owner.lock");
            DeleteFileW(p);
        }
    }
    if (mutex) {
        ReleaseMutex(mutex);
        CloseHandle(mutex);
    }
    return error_code ? 1 : 0;
}

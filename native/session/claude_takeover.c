#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include "claude_takeover.h"
#include "claude_msix.h"
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wchar.h>

static DWORD process_user(HANDLE process, BYTE sid[SECURITY_MAX_SID_SIZE]) {
    HANDLE token;
    BYTE buffer[256];
    DWORD size;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return GetLastError();
    BOOL valid = GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) &&
                 CopySid(SECURITY_MAX_SID_SIZE, sid, ((TOKEN_USER *)buffer)->User.Sid);
    DWORD error = valid ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    return error;
}

static DWORD set_identity(CLAUDE_TAKEOVER *state) {
    CLAUDE_TAKEOVER_IDENTITY *record = &state->identity;
    size_t length = wcsnlen(record->image, ARRAYSIZE(record->image));
    if (record->version != 1 || !IsValidSid(record->sid) || !length ||
        length == ARRAYSIZE(record->image) || _wcsnicmp(record->image, L"\\Device\\", 8))
        return ERROR_INVALID_DATA;
    state->app_id.data = (BYTE *)record->image;
    state->app_id.size = (UINT32)((length + 1) * sizeof(wchar_t));
    return ERROR_SUCCESS;
}

DWORD ClaudeTakeoverBind(CLAUDE_TAKEOVER *state, const wchar_t *record, const wchar_t *image,
                         const wchar_t *package, HANDLE parent) {
    DWORD error = process_user(parent, state->identity.sid);
    if (error)
        return error;
    if (!ProcessIdToSessionId(GetProcessId(parent), &state->session))
        return GetLastError();
    state->parent = parent;
    state->image = image;
    state->package = package;
    HANDLE file = CreateFileW(image, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    wchar_t physical[1024];
    DWORD length = GetFinalPathNameByHandleW(file, physical, ARRAYSIZE(physical), VOLUME_NAME_DOS);
    CloseHandle(file);
    if (!length || length >= ARRAYSIZE(physical) || wcsncmp(physical, L"\\\\?\\", 4))
        return ERROR_INVALID_NAME;
    FWP_BYTE_BLOB *id = NULL;
    error = FwpmGetAppIdFromFileName0(physical + 4, &id);
    if (error)
        return error;
    if (!id || !id->data || id->size < sizeof(wchar_t) || id->size > sizeof(state->identity.image) ||
        id->size % sizeof(wchar_t) || ((wchar_t *)id->data)[id->size / sizeof(wchar_t) - 1])
        error = ERROR_INVALID_DATA;
    if (!error)
        memcpy(state->identity.image, id->data, id->size);
    FwpmFreeMemory0((void **)&id);
    state->identity.version = 1;
    if (!error)
        error = set_identity(state);
    if (error)
        return error;
    state->journal = CreateFileW(record, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW,
                                  FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (state->journal == INVALID_HANDLE_VALUE)
        return GetLastError();
    DWORD written;
    if (!WriteFile(state->journal, &state->identity, sizeof(state->identity), &written, NULL) ||
        written != sizeof(state->identity) || !FlushFileBuffers(state->journal))
        return ERROR_WRITE_FAULT;
    return ERROR_SUCCESS;
}

DWORD ClaudeTakeoverRead(CLAUDE_TAKEOVER *state, const wchar_t *record) {
    HANDLE file = CreateFileW(record, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    BY_HANDLE_FILE_INFORMATION info;
    DWORD read;
    BOOL valid = GetFileInformationByHandle(file, &info) &&
                 !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
                 info.nNumberOfLinks == 1 && !info.nFileSizeHigh && info.nFileSizeLow == sizeof(state->identity) &&
                 ReadFile(file, &state->identity, sizeof(state->identity), &read, NULL) &&
                 read == sizeof(state->identity);
    if (!valid) {
        CloseHandle(file);
        return ERROR_INVALID_DATA;
    }
    state->journal = file;
    return set_identity(state);
}

static BOOL covered_image(CLAUDE_TAKEOVER *state, HANDLE process) {
    wchar_t path[1024];
    DWORD length = ARRAYSIZE(path);
    return QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, path, &length) &&
           !_wcsicmp(path, state->identity.image);
}

static BOOL CALLBACK close_window(HWND window, LPARAM target) {
    DWORD pid;
    GetWindowThreadProcessId(window, &pid);
    if (pid == (DWORD_PTR)target)
        PostMessageW(window, WM_CLOSE, 0, 0);
    return TRUE;
}

DWORD ClaudeTakeoverFind(CLAUDE_TAKEOVER *state, BOOL restart, BOOL *active,
                         DWORD (*on_active)(HANDLE)) {
    *active = FALSE;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return GetLastError();
    HANDLE targets[128];
    DWORD count = 0;
    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    BOOL more = Process32FirstW(snapshot, &entry);
    DWORD error = more ? ERROR_SUCCESS : GetLastError();
    for (; more && !error; more = Process32NextW(snapshot, &entry)) {
        DWORD pid = entry.th32ProcessID;
        if (pid == state->root_pid || _wcsicmp(entry.szExeFile, L"Claude.exe"))
            continue;
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
                                         (restart ? PROCESS_TERMINATE : 0), FALSE, pid);
        if (!process) {
            if (GetLastError() != ERROR_INVALID_PARAMETER)
                error = GetLastError();
            continue;
        }
        BYTE sid[SECURITY_MAX_SID_SIZE];
        if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
            error = process_user(process, sid);
            if (!error && EqualSid(sid, state->identity.sid)) {
                BOOL covered = covered_image(state, process);
                wchar_t name[PACKAGE_FULL_NAME_MAX_LENGTH + 1], family[PACKAGE_FAMILY_NAME_MAX_LENGTH + 1];
                UINT32 length = ARRAYSIZE(name), family_length = ARRAYSIZE(family);
                BOOL claude = GetPackageFullName(process, &length, name) == ERROR_SUCCESS &&
                              PackageFamilyNameFromFullName(name, &family_length, family) == ERROR_SUCCESS &&
                              !_wcsicmp(family, L"Claude_pzs8sxrjxfjjc");
                if (covered || claude) {
                    *active = TRUE;
                    if (on_active)
                        error = on_active(process);
                    DWORD session;
                    if (restart && (!covered || !claude || !ProcessIdToSessionId(pid, &session) ||
                                    session != state->session || count == ARRAYSIZE(targets)))
                        error = ERROR_BUSY;
                    else if (restart) {
                        targets[count++] = process;
                        process = NULL;
                    }
                }
            }
        }
        if (process)
            CloseHandle(process);
    }
    if (!error && GetLastError() != ERROR_NO_MORE_FILES)
        error = GetLastError();
    CloseHandle(snapshot);
    if (!error && count) {
        for (DWORD i = 0; i < count; ++i)
            EnumWindows(close_window, GetProcessId(targets[i]));
        WaitForSingleObject(targets[0], 2000);
        for (DWORD i = 0; i < count; ++i)
            if (WaitForSingleObject(targets[i], 0) != WAIT_OBJECT_0 &&
                !TerminateProcess(targets[i], 1) && WaitForSingleObject(targets[i], 0) != WAIT_OBJECT_0)
                error = GetLastError();
        for (DWORD i = 0; i < count; ++i)
            if (WaitForSingleObject(targets[i], 2000) != WAIT_OBJECT_0)
                error = ERROR_BUSY;
    }
    for (DWORD i = 0; i < count; ++i)
        CloseHandle(targets[i]);
    return error;
}

static ULONGLONG process_birth(HANDLE process) {
    FILETIME born, exited, kernel, user;
    if (!GetProcessTimes(process, &born, &exited, &kernel, &user))
        return 0;
    return ((ULONGLONG)born.dwHighDateTime << 32) | born.dwLowDateTime;
}

BOOL ClaudeTakeoverCovered(CLAUDE_TAKEOVER *state, HANDLE process) {
    return covered_image(state, process) &&
           ClaudeMSIXMatches(process, state->image, state->package, state->identity.sid);
}

typedef struct {
    DWORD pid, thread;
    ULONGLONG created;
    ULONG_PTR job, job_changed;
} TAKEOVER_PROCESS;

enum pipe_operation { PIPE_CONNECT, PIPE_READ, PIPE_WRITE };

static DWORD pipe_operation(CLAUDE_TAKEOVER *state, enum pipe_operation operation, void *buffer, DWORD size) {
    OVERLAPPED io = {0};
    io.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!io.hEvent)
        return GetLastError();
    DWORD transferred = 0;
    BOOL done;
    if (operation == PIPE_CONNECT)
        done = ConnectNamedPipe(state->pipe, &io);
    else if (operation == PIPE_READ)
        done = ReadFile(state->pipe, buffer, size, &transferred, &io);
    else
        done = WriteFile(state->pipe, buffer, size, &transferred, &io);
    DWORD error = done ? ERROR_SUCCESS : GetLastError();
    if (operation == PIPE_CONNECT && error == ERROR_PIPE_CONNECTED)
        error = ERROR_SUCCESS;
    if (error == ERROR_IO_PENDING) {
        HANDLE waits[] = {io.hEvent, state->launcher};
        DWORD wait = WaitForMultipleObjects(ARRAYSIZE(waits), waits, FALSE, 12000);
        if (wait == WAIT_OBJECT_0) {
            error = GetOverlappedResult(state->pipe, &io, &transferred, FALSE) ? ERROR_SUCCESS : GetLastError();
        } else {
            CancelIoEx(state->pipe, &io);
            GetOverlappedResult(state->pipe, &io, &transferred, TRUE);
            error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_PROCESS_ABORTED;
        }
    }
    CloseHandle(io.hEvent);
    if (!error && operation != PIPE_CONNECT && transferred != size)
        error = ERROR_INVALID_DATA;
    return error;
}

static BOOL pipe_name(const wchar_t *folder, wchar_t name[128]) {
    const wchar_t *leaf = wcsrchr(folder, L'\\');
    return leaf && swprintf_s(name, 128, L"\\\\.\\pipe\\ProxyHarborClaude-%ls", leaf + 1) > 0;
}

static DWORD bind_worker(CLAUDE_TAKEOVER *state, const wchar_t *folder) {
    wchar_t path[1200], actual[1024], executable[1024];
    if (swprintf_s(path, ARRAYSIZE(path), L"%ls\\takeover-worker.txt", folder) < 0)
        return ERROR_INVALID_NAME;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    BY_HANDLE_FILE_INFORMATION info;
    char text[96] = {0}, canonical[96];
    DWORD count, pid = 0;
    ULONGLONG born = 0;
    BOOL valid = GetFileInformationByHandle(file, &info) &&
                 !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
                 info.nNumberOfLinks == 1 && !info.nFileSizeHigh && info.nFileSizeLow < sizeof(text) &&
                 ReadFile(file, text, sizeof(text) - 1, &count, NULL) && count == info.nFileSizeLow &&
                 sscanf_s(text, "%lu %llu", &pid, &born) == 2 && pid && born &&
                 sprintf_s(canonical, sizeof(canonical), "%lu %llu\n", pid, born) == (int)count &&
                 !memcmp(text, canonical, count);
    CloseHandle(file);
    if (!valid)
        return ERROR_INVALID_DATA;
    HANDLE worker = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
                                PROCESS_TERMINATE | PROCESS_DUP_HANDLE, FALSE, pid);
    if (!worker)
        return GetLastError();
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD length = ARRAYSIZE(actual);
    DWORD own_length = GetModuleFileNameW(NULL, executable, ARRAYSIZE(executable));
    valid = process_birth(worker) == born && WaitForSingleObject(worker, 0) == WAIT_TIMEOUT &&
            !process_user(worker, sid) && EqualSid(sid, state->identity.sid) &&
            own_length && own_length < ARRAYSIZE(executable) &&
            QueryFullProcessImageNameW(worker, 0, actual, &length) && !_wcsicmp(actual, executable);
    if (valid) {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W entry = {0};
        entry.dwSize = sizeof(entry);
        valid = FALSE;
        if (snapshot != INVALID_HANDLE_VALUE) {
            for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
                if (entry.th32ProcessID == pid) {
                    valid = entry.th32ParentProcessID == GetProcessId(state->parent);
                    break;
                }
            }
            CloseHandle(snapshot);
        }
    }
    if (!valid) {
        CloseHandle(worker);
        return ERROR_INVALID_OWNER;
    }
    state->launcher = worker;
    return ERROR_SUCCESS;
}

DWORD ClaudeTakeoverPrepare(CLAUDE_TAKEOVER *state, const wchar_t *folder, unsigned proxy_port) {
    state->prepare_stage = "create_pipe";
    wchar_t name[128], sddl[300], *sid = NULL;
    if (!pipe_name(folder, name))
        return ERROR_INVALID_NAME;
    if (!ConvertSidToStringSidW(state->identity.sid, &sid))
        return GetLastError();
    int formatted = swprintf_s(sddl, ARRAYSIZE(sddl),
                               L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%ls)S:(ML;;NW;;;ME)", sid);
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (formatted < 0 || !ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL))
        return ERROR_INVALID_SECURITY_DESCR;
    SECURITY_ATTRIBUTES access = {sizeof(access), descriptor, FALSE};
    state->pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                                    1, 4096, 4096, 0, &access);
    DWORD error = state->pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    LocalFree(descriptor);
    if (!error) {
        state->prepare_stage = "bind_worker";
        error = bind_worker(state, folder);
    }
    if (!error) {
        state->prepare_stage = "connect_worker";
        error = pipe_operation(state, PIPE_CONNECT, NULL, 0);
    }
    ULONG client;
    if (!error && (!GetNamedPipeClientProcessId(state->pipe, &client) || client != GetProcessId(state->launcher)))
        error = ERROR_INVALID_OWNER;
    if (!error) {
        state->prepare_stage = "bind_proxy_port";
        DWORD port = proxy_port;
        error = pipe_operation(state, PIPE_WRITE, &port, sizeof(port));
    }
    TAKEOVER_PROCESS message = {0};
    if (!error) {
        state->prepare_stage = "read_worker";
        error = pipe_operation(state, PIPE_READ, &message, sizeof(message));
    }
    if (error)
        return error;
    if (!message.pid || !message.thread || !message.created || !message.job || !message.job_changed)
        return ERROR_INVALID_DATA;
    state->prepare_stage = "verify_root";
    HANDLE app = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                             FALSE, message.pid);
    HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, message.thread);
    BOOL member = FALSE;
    if (!app || !thread || GetProcessIdOfThread(thread) != message.pid ||
        process_birth(app) != message.created || !ClaudeTakeoverCovered(state, app) ||
        !DuplicateHandle(state->launcher, (HANDLE)message.job, GetCurrentProcess(),
                         &state->job, JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE, FALSE, 0) ||
        !IsProcessInJob(app, state->job, &member) || !member ||
        !DuplicateHandle(state->launcher, (HANDLE)message.job_changed, GetCurrentProcess(),
                         &state->job_changed, SYNCHRONIZE, FALSE, 0)) {
        error = ERROR_INVALID_OWNER;
        if (state->job) {
            CloseHandle(state->job);
            state->job = NULL;
        }
    } else {
        state->root_pid = message.pid;
        state->root = app;
        app = NULL;
    }
    if (thread)
        CloseHandle(thread);
    if (app)
        CloseHandle(app);
    return error;
}

DWORD ClaudeTakeoverResume(CLAUDE_TAKEOVER *state) {
    BYTE go = 1, confirmed = 0;
    DWORD error = pipe_operation(state, PIPE_WRITE, &go, sizeof(go));
    if (!error)
        error = pipe_operation(state, PIPE_READ, &confirmed, sizeof(confirmed));
    return error ? error : confirmed == go ? ERROR_SUCCESS : ERROR_PROCESS_ABORTED;
}

DWORD ClaudeTakeoverHealth(CLAUDE_TAKEOVER *state) {
    if (WaitForSingleObject(state->launcher, 0) == WAIT_TIMEOUT)
        return ERROR_SUCCESS;
    DWORD error;
    return GetExitCodeProcess(state->launcher, &error) && error ? error : ERROR_PROCESS_ABORTED;
}

static BOOL same_user_session(CLAUDE_TAKEOVER *state, HANDLE process) {
    DWORD session;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    return ProcessIdToSessionId(GetProcessId(process), &session) && session == state->session &&
           !process_user(process, sid) && EqualSid(sid, state->identity.sid) &&
           WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}

#define JOB_INITIAL_MEMBERS 256u
#define JOB_LIST_BYTES (1024u * 1024u)
#define JOB_RETRY_MS 200u

// The supervisor is the sole reader. Keep the snapshot allocation for
// both scans and successor selection; never consume a partial result.
static DWORD job_members(CLAUDE_TAKEOVER *state) {
    const DWORD header = (DWORD)offsetof(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    const DWORD max_count = (JOB_LIST_BYTES - header) / (DWORD)sizeof(ULONG_PTR);
    ULONGLONG start = GetTickCount64();
    DWORD capacity = state->member_capacity ? state->member_capacity : JOB_INITIAL_MEMBERS;
    state->failure_stage = "job_members";
    for (unsigned attempt = 0; attempt < 12; ++attempt) {
        if (state->scan_cancelled && state->scan_cancelled())
            return ERROR_CANCELLED;
        if (attempt && GetTickCount64() - start >= JOB_RETRY_MS)
            return ERROR_TIMEOUT;
        if (capacity > max_count)
            return ERROR_NOT_ENOUGH_MEMORY;
        DWORD bytes = header + capacity * (DWORD)sizeof(ULONG_PTR);
        if (capacity != state->member_capacity) {
            void *next = realloc(state->members, bytes);
            if (!next)
                return ERROR_OUTOFMEMORY;
            if (state->member_capacity)
                ++state->member_growths;
            state->members = next;
            state->member_capacity = capacity;
        }
        JOBOBJECT_BASIC_PROCESS_ID_LIST *list = state->members;
        DWORD needed = 0;
        if (QueryInformationJobObject(state->job, JobObjectBasicProcessIdList, list, bytes, NULL)) {
            DWORD count = list->NumberOfProcessIdsInList;
            needed = list->NumberOfAssignedProcesses;
            if (count > capacity || count > needed)
                return ERROR_INVALID_DATA;
            if (count == needed) {
                state->member_count = count;
                if (count > state->member_peak)
                    state->member_peak = count;
                state->failure_stage = NULL;
                return 0;
            }
        } else {
            DWORD error = GetLastError();
            if (error != ERROR_MORE_DATA && error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_BAD_LENGTH)
                return error;
        }
        ++state->member_retries;
        if (capacity == max_count)
            return ERROR_NOT_ENOUGH_MEMORY;
        capacity = min(max_count, max(capacity * 2, needed));
    }
    return ERROR_TIMEOUT;
}

// Only members of the original Job are eligible. A top-level window is a
// preference among verified candidates, including windows hidden to the tray.
struct window_rank {
    DWORD pid;
    unsigned rank;
};

static BOOL CALLBACK rank_window(HWND window, LPARAM context) {
    struct window_rank *match = (void *)context;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid == match->pid && !GetWindow(window, GW_OWNER)) {
        match->rank = IsWindowVisible(window) ? 3 : 2;
        if (match->rank == 3)
            return FALSE;
    }
    return TRUE;
}

DWORD ClaudeTakeoverSuccessor(CLAUDE_TAKEOVER *state, HANDLE *successor) {
    *successor = NULL;
    DWORD error = job_members(state);
    if (error)
        return error;
    JOBOBJECT_BASIC_PROCESS_ID_LIST *list = state->members;
    unsigned best = 0;
    BOOL ambiguous = FALSE;
    for (DWORD i = 0; i < list->NumberOfProcessIdsInList; ++i) {
        if (state->scan_cancelled && state->scan_cancelled()) {
            if (*successor)
                CloseHandle(*successor);
            *successor = NULL;
            return ERROR_CANCELLED;
        }
        DWORD pid = (DWORD)list->ProcessIdList[i];
        if (pid == state->root_pid)
            continue;
        HANDLE candidate = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!candidate)
            continue;
        BOOL member = FALSE;
        if (IsProcessInJob(candidate, state->job, &member) && member &&
            same_user_session(state, candidate) && ClaudeTakeoverCovered(state, candidate)) {
            struct window_rank match = {pid, 1};
            EnumWindows(rank_window, (LPARAM)&match);
            if (match.rank > best) {
                if (*successor)
                    CloseHandle(*successor);
                *successor = candidate;
                best = match.rank;
                ambiguous = FALSE;
                continue;
            }
            if (match.rank == best)
                ambiguous = TRUE;
        }
        CloseHandle(candidate);
    }
    if (ambiguous) {
        state->failure_stage = "successor_conflict";
        CloseHandle(*successor);
        *successor = NULL;
        return ERROR_MORE_DATA;
    }
    return ERROR_SUCCESS;
}

// Log newly covered images once, without recording command lines or full paths.
static void report_component(const wchar_t *folder, DWORD pid, const wchar_t *path, DWORD error) {
    const char *reason = error ? "coverage_failed" : "child_covered";
    const wchar_t *leaf = wcsrchr(path, L'\\');
    leaf = leaf ? leaf + 1 : path;
    char image[128] = {0}, report[256];
    for (size_t i = 0; i + 1 < ARRAYSIZE(image) && leaf[i]; ++i) {
        wchar_t c = leaf[i];
        image[i] = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                   (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' || c == L'_' ? (char)c : '_';
    }
    int length = sprintf_s(report, sizeof(report), "{\"pid\":%lu,\"image\":\"%s\",\"reason\":\"%s\"}\n",
                           pid, image, reason);
    if (length < 0)
        return;
    wchar_t log_path[1200];
    if (swprintf_s(log_path, ARRAYSIZE(log_path), L"%ls\\takeover-components.log", folder) >= 0) {
        HANDLE log = CreateFileW(log_path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                                 FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (log != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER size;
            DWORD written;
            if (GetFileSizeEx(log, &size) && size.QuadPart < 65536)
                WriteFile(log, report, (DWORD)length, &written, NULL);
            CloseHandle(log);
        }
    }
    if (!error)
        return;
    wchar_t report_path[1200];
    if (swprintf_s(report_path, ARRAYSIZE(report_path), L"%ls\\takeover-component.json", folder) < 0)
        return;
    HANDLE file = CreateFileW(report_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(file, report, (DWORD)length, &written, NULL);
        CloseHandle(file);
    }
}

// A short-lived helper may already be gone, or its PID may have been reused
// outside this Job. Check the open handle before using its image for policy.
DWORD ClaudeTakeoverScan(CLAUDE_TAKEOVER *state, const wchar_t *folder,
                         DWORD (*cover)(const wchar_t *, BOOL *)) {
    DWORD error = job_members(state);
    if (error)
        return error;
    DWORD first_failure = 0;
    for (DWORD i = 0; i < state->member_count; ++i) {
        if (state->scan_cancelled && state->scan_cancelled())
            return first_failure ? first_failure : ERROR_CANCELLED;
        DWORD pid = (DWORD)state->members->ProcessIdList[i];
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!process) {
            DWORD open_error = GetLastError();
            if (open_error != ERROR_INVALID_PARAMETER && !first_failure) {
                state->failure_stage = "process_open";
                first_failure = open_error;
            }
            continue;
        }
        error = 0;
        BOOL member = FALSE;
        wchar_t path[1024];
        DWORD length = ARRAYSIZE(path);
        if (!IsProcessInJob(process, state->job, &member))
            error = GetLastError();
        else if (member && !same_user_session(state, process))
            error = ERROR_INVALID_OWNER;
        else if (member && !QueryFullProcessImageNameW(process, 0, path, &length))
            error = GetLastError();
        if (error) {
            // An exiting console host can deny image queries just before its
            // handle signals. Never suppress a failure on a live process.
            if (WaitForSingleObject(process, 50) == WAIT_OBJECT_0)
                error = 0;
        } else if (member) {
            const wchar_t *image = !wcsncmp(path, L"\\\\?\\", 4) ? path + 4 : path;
            if (_wcsicmp(image, state->image)) {
                BOOL added = FALSE;
                error = cover(image, &added);
                if (error || added)
                    report_component(folder, pid, image, error);
            }
        }
        CloseHandle(process);
        // Continue covering other members even if one cannot be verified.
        if (error && !first_failure) {
            state->failure_stage = error == ERROR_INVALID_OWNER ? "process_identity" : "process_check";
            first_failure = error;
        }
    }
    return first_failure;
}

static void report_containment(const wchar_t *folder, BOOL job, DWORD error) {
    wchar_t path[1200];
    if (swprintf_s(path, ARRAYSIZE(path), L"%ls\\takeover-containment.json", folder) < 0)
        return;
    char text[96];
    int length = sprintf_s(text, sizeof(text), "{\"job\":%s,\"error\":%lu}\n",
                           job ? "true" : "false", error);
    if (length < 0)
        return;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return;
    DWORD written;
    WriteFile(file, text, (DWORD)length, &written, NULL);
    CloseHandle(file);
}

static DWORD stop_job(HANDLE job) {
    ULONGLONG deadline = GetTickCount64() + 3000;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    if (!TerminateJobObject(job, 1))
        return GetLastError();
    do {
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
                                       &info, sizeof(info), NULL))
            return GetLastError();
        if (!info.ActiveProcesses)
            return ERROR_SUCCESS;
        Sleep(25);
    } while (GetTickCount64() < deadline);
    return ERROR_TIMEOUT;
}

// Attach before assigning the suspended root. The port is only a wake-up
// hint: notifications may be dropped, so the guardian also scans on a timer.
static HANDLE watch_job(HANDLE job) {
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (!port)
        return NULL;
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT association = {job, port};
    if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation,
                                 &association, sizeof(association))) {
        CloseHandle(port);
        return NULL;
    }
    return port;
}

// The worker stays alive across root changes. Only the guardian pipe controls
// shutdown. Never wait for a child to be approved, or act on a queued PID.
static void supervise_processes(HANDLE pipe, HANDLE port, HANDLE changed) {
    while (PeekNamedPipe(pipe, NULL, 0, NULL, NULL, NULL)) {
        if (!port) {
            Sleep(100);
            continue;
        }
        DWORD message;
        ULONG_PTR key;
        OVERLAPPED *payload;
        if (GetQueuedCompletionStatus(port, &message, &key, &payload, 100)) {
            if (message == JOB_OBJECT_MSG_NEW_PROCESS)
                SetEvent(changed);
        } else if (GetLastError() != WAIT_TIMEOUT) {
            port = NULL; // Periodic scans still run if notification delivery fails.
        }
    }
}

DWORD ClaudeTakeoverWorker(CLAUDE_TAKEOVER *state, const wchar_t *folder, DWORD desktop_parent, unsigned proxy_port) {
    wchar_t name[128], journal[1200];
    if (!pipe_name(folder, name) ||
        swprintf_s(journal, ARRAYSIZE(journal), L"%ls\\takeover.bin", folder) < 0)
        return ERROR_INVALID_NAME;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    HANDLE token = NULL;
    TOKEN_ELEVATION elevation;
    DWORD size;
    if (process_user(GetCurrentProcess(), sid) ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return ERROR_INVALID_OWNER;
    BOOL ordinary = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
                    !elevation.TokenIsElevated;
    CloseHandle(token);
    if (!ordinary)
        return ERROR_INVALID_OWNER;
    HANDLE desktop = OpenProcess(SYNCHRONIZE, FALSE, desktop_parent);
    if (!desktop)
        return GetLastError();
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD connection_error = ERROR_TIMEOUT;
    ULONGLONG deadline = GetTickCount64() + 120000;
    while (GetTickCount64() < deadline && WaitForSingleObject(desktop, 0) == WAIT_TIMEOUT) {
        pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (pipe != INVALID_HANDLE_VALUE)
            break;
        connection_error = GetLastError();
        if (connection_error != ERROR_FILE_NOT_FOUND && connection_error != ERROR_PIPE_BUSY)
            break;
        Sleep(100);
    }
    CloseHandle(desktop);
    if (pipe == INVALID_HANDLE_VALUE)
        return connection_error;
    DWORD error = ClaudeTakeoverRead(state, journal);
    PROCESS_INFORMATION app = {0};
    HANDLE job = NULL;
    HANDLE changed = NULL, port = NULL;
    if (error || !EqualSid(sid, state->identity.sid)) {
        if (!error)
            error = ERROR_INVALID_OWNER;
        goto done;
    }
    DWORD bound_port = 0, transferred;
    // Both sides read the request independently. Verify the port the guardian
    // bound before constructing the suspended client's launch command.
    if (!ReadFile(pipe, &bound_port, sizeof(bound_port), &transferred, NULL) ||
        transferred != sizeof(bound_port) || bound_port != proxy_port) {
        error = ERROR_INVALID_DATA;
        goto done;
    }
    error = ERROR_INVALID_OWNER;
    wchar_t local[1024], command[1400];
    DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, ARRAYSIZE(local));
    if (!length || length >= ARRAYSIZE(local) ||
        swprintf_s(command, ARRAYSIZE(command),
                    L"\"%ls\\Microsoft\\WindowsApps\\claude-desktop.exe\" --proxy-server=http://127.0.0.1:%u --proxy-bypass-list=\"<-loopback>\"",
                    local, proxy_port) < 0) {
        error = ERROR_INVALID_NAME;
        goto done;
    }
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!changed || !CreateProcessW(NULL, command, NULL, NULL, FALSE, CREATE_SUSPENDED,
                                  NULL, local, &startup, &app)) {
        error = GetLastError();
        goto done;
    }
    if (!ClaudeTakeoverCovered(state, app.hProcess))
        goto done;
    job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job)
        port = watch_job(job);
    if (!job ||
        !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !AssignProcessToJobObject(job, app.hProcess)) {
        error = GetLastError();
        report_containment(folder, FALSE, error);
        if (job)
            CloseHandle(job);
        job = NULL;
        goto done;
    }
    report_containment(folder, TRUE, 0);
    TAKEOVER_PROCESS message = {app.dwProcessId, app.dwThreadId, process_birth(app.hProcess),
                                (ULONG_PTR)job, (ULONG_PTR)changed};
    BYTE go = 0;
    error = ERROR_PROCESS_ABORTED;
    if (message.created && WriteFile(pipe, &message, sizeof(message), &transferred, NULL) &&
        transferred == sizeof(message) && ReadFile(pipe, &go, sizeof(go), &transferred, NULL) &&
        transferred == sizeof(go) && go == 1 && ResumeThread(app.hThread) == 1 &&
        WriteFile(pipe, &go, sizeof(go), &transferred, NULL) && transferred == sizeof(go)) {
        supervise_processes(pipe, port, changed);
        error = ERROR_SUCCESS;
    }
done:
    if (changed)
        CloseHandle(changed);
    if (port)
        CloseHandle(port);
    if (job) {
        DWORD stop_error = stop_job(job);
        if (stop_error)
            error = stop_error;
        CloseHandle(job);
    }
    if (app.hProcess) {
        if (error && !job)
            TerminateProcess(app.hProcess, 1);
        CloseHandle(app.hProcess);
        CloseHandle(app.hThread);
    }
    CloseHandle(pipe);
    return error;
}

DWORD ClaudeTakeoverStop(CLAUDE_TAKEOVER *state) {
    if (state->pipe && state->pipe != INVALID_HANDLE_VALUE)
        CloseHandle(state->pipe);
    state->pipe = NULL;
    DWORD wait = WaitForSingleObject(state->launcher, 4000);
    if (wait != WAIT_OBJECT_0)
        return wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
    DWORD error;
    return GetExitCodeProcess(state->launcher, &error) ? error : GetLastError();
}

void ClaudeTakeoverRelease(CLAUDE_TAKEOVER *state) {
    free(state->members);
    state->members = NULL;
    state->member_capacity = 0;
    if (state->job_changed) {
        CloseHandle(state->job_changed);
        state->job_changed = NULL;
    }
    if (state->pipe && state->pipe != INVALID_HANDLE_VALUE)
        CloseHandle(state->pipe);
    state->pipe = NULL;
    if (state->launcher) {
        if (WaitForSingleObject(state->launcher, 3000) != WAIT_OBJECT_0) {
            TerminateProcess(state->launcher, 1);
            WaitForSingleObject(state->launcher, 3000);
        }
        CloseHandle(state->launcher);
        state->launcher = NULL;
    }
    if (state->job) {
        TerminateJobObject(state->job, 1);
        CloseHandle(state->job);
        state->job = NULL;
    }
    if (state->root) {
        WaitForSingleObject(state->root, 3000);
        CloseHandle(state->root);
        state->root = NULL;
    }
    if (state->journal && state->journal != INVALID_HANDLE_VALUE)
        CloseHandle(state->journal);
    state->journal = NULL;
}


#pragma once
#include <winsvc.h>
#include "claude_msix.h"

// The caller has already verified the installed MSIX path. Never obtain a
// policy target from a service command line or a process basename.
static BOOL cowork_image(const wchar_t *root, wchar_t out[1024]) {
    const wchar_t *leaf = wcsrchr(root, L'\\');
    return leaf && (size_t)(leaf - root) + ARRAYSIZE(L"\\resources\\cowork-svc.exe") <= 1024 &&
           !_wcsicmp(leaf, L"\\Claude.exe") &&
           swprintf_s(out, 1024, L"%.*ls\\resources\\cowork-svc.exe",
                      (int)(leaf - root), root) > 0;
}

static const wchar_t *cowork_dos_path(const wchar_t *path) {
    return !wcsncmp(path, L"\\\\?\\", 4) || !wcsncmp(path, L"\\??\\", 4) ? path + 4 : path;
}

static BOOL cowork_matches(const wchar_t *path, const wchar_t *expected) {
    if (!path || !*expected)
        return FALSE;
    path = cowork_dos_path(path);
    if (!_wcsicmp(path, expected))
        return TRUE;
    // MSIX can register C:\Program Files\WindowsApps while the live service
    // uses another volume. Only compare local file identities, never a UNC
    // path or a basename alone.
    const wchar_t *leaf = wcsrchr(path, L'\\');
    if (!leaf || _wcsicmp(leaf, L"\\cowork-svc.exe") ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\' || wcschr(path + 2, L':'))
        return FALSE;
    wchar_t drive[] = {path[0], L':', L'\\', 0};
    return GetDriveTypeW(drive) == DRIVE_FIXED && ClaudeMSIXSameInstalledImage(path, expected);
}

static DWORD cowork_process(HANDLE process, const wchar_t *expected, BOOL *by_id) {
    wchar_t path[1024];
    DWORD n = ARRAYSIZE(path);
    if (!QueryFullProcessImageNameW(process, 0, path, &n))
        return GetLastError();
    if (!cowork_matches(path, expected))
        return ERROR_INVALID_OWNER;
    if (by_id)
        *by_id = _wcsicmp(cowork_dos_path(path), expected) != 0;
    return 0;
}

// With a PID, corroborate the SCM identity without opening a protected process.
// Without a PID, look for residual images after the service reports STOPPED.
static DWORD cowork_snapshot(const wchar_t *expected, DWORD pid) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return GetLastError();
    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    DWORD error = 0;
    BOOL more = Process32FirstW(snapshot, &entry);
    while (more) {
        if (pid && entry.th32ProcessID == pid) {
            error = _wcsicmp(entry.szExeFile, L"cowork-svc.exe") ? ERROR_INVALID_OWNER : 0;
            break;
        }
        if (!pid && !_wcsicmp(entry.szExeFile, L"cowork-svc.exe")) {
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                         FALSE, entry.th32ProcessID);
            if (!process) {
                error = GetLastError();
                if (error == ERROR_INVALID_PARAMETER)
                    error = 0;
            } else {
                error = cowork_process(process, expected, NULL);
                if (error == ERROR_INVALID_OWNER)
                    error = 0;
                else if (!error)
                    error = ERROR_BUSY;
                CloseHandle(process);
            }
            if (error)
                break;
        }
        more = Process32NextW(snapshot, &entry);
    }
    if (!more) {
        DWORD ended = GetLastError();
        error = ended != ERROR_NO_MORE_FILES ? ended : (pid ? ERROR_RETRY : 0);
    }
    CloseHandle(snapshot);
    return error;
}

static DWORD cowork_residual(const wchar_t *expected) {
    return cowork_snapshot(expected, 0);
}

typedef struct {
    DWORD state, pid;
    DWORD runtime_type, running_pid;
    const char *check;
    const char *identity;
    DWORD process_error;
    BOOL stop_sent;
} COWORK_STATUS;

// MSIX services can carry the package flag in addition to the process type.
// Accept exactly these two combinations, never a shared host or a driver.
static BOOL cowork_own_process(DWORD type) {
    return type == SERVICE_WIN32_OWN_PROCESS ||
           type == (SERVICE_WIN32_OWN_PROCESS | SERVICE_PKG_SERVICE);
}

static BOOL cowork_command_matches(const wchar_t *command, const wchar_t *expected) {
    if (!command || !*expected)
        return FALSE;
    BOOL quoted = *command == L'"';
    if (quoted)
        ++command;
    if (!quoted)
        return cowork_matches(command, expected);
    const wchar_t *end = wcschr(command, L'"');
    wchar_t image[1024];
    if (!end || end == command || (size_t)(end - command) >= ARRAYSIZE(image) ||
        (end[1] && end[1] != L' ' && end[1] != L'\t'))
        return FALSE;
    wcsncpy_s(image, ARRAYSIZE(image), command, (size_t)(end - command));
    return cowork_matches(image, expected);
}

static DWORD cowork_identity(SC_HANDLE service, const wchar_t *expected, COWORK_STATUS *result) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, result->pid);
    BOOL by_id = FALSE;
    DWORD error = process ? cowork_process(process, expected, &by_id) : GetLastError();
    if (process)
        CloseHandle(process);
    if (!error) {
        result->identity = by_id ? "live_file_id" : "live_image";
        return 0;
    }
    result->process_error = error;
    result->check = process ? "process_path" : "open_process";
    // Never override an observed path mismatch. Only a packaged own-process
    // service qualifies for the access-denied fallback, never a shared host.
    if (error != ERROR_ACCESS_DENIED ||
        result->runtime_type != (SERVICE_WIN32_OWN_PROCESS | SERVICE_PKG_SERVICE))
        return error;
    union {
        QUERY_SERVICE_CONFIGW config;
        BYTE bytes[8192];
    } buffer;
    DWORD needed;
    result->check = "service_config";
    if (!QueryServiceConfigW(service, &buffer.config, sizeof(buffer), &needed))
        return GetLastError();
    if (!cowork_own_process(buffer.config.dwServiceType) ||
        !cowork_command_matches(buffer.config.lpBinaryPathName, expected))
        return ERROR_INVALID_OWNER;
    result->check = "service_pid_image";
    error = cowork_snapshot(expected, result->pid);
    if (!error) {
        result->identity = "package_config_and_pid";
        result->check = NULL;
    }
    return error;
}

static DWORD cowork_query(SC_HANDLE service, COWORK_STATUS *result) {
    SERVICE_STATUS_PROCESS s;
    DWORD needed;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)&s, sizeof(s), &needed)) {
        result->check = "service_status";
        return GetLastError();
    }
    result->runtime_type = s.dwServiceType;
    result->state = s.dwCurrentState;
    result->pid = s.dwProcessId;
    if (!cowork_own_process(s.dwServiceType)) {
        result->check = "runtime_type";
        return ERROR_INVALID_OWNER;
    }
    return 0;
}

static DWORD cowork_control(SC_HANDLE service, const wchar_t *expected, BOOL stop,
                            COWORK_STATUS *result) {
    ULONGLONG deadline = GetTickCount64() + 10000;
    for (;;) {
        DWORD error = cowork_query(service, result);
        if (error || result->state == SERVICE_STOPPED || !stop)
            return error;
        // SCM does not guarantee a usable PID during start/stop transitions.
        if (!result->stop_sent && result->state != SERVICE_STOP_PENDING &&
            result->state != SERVICE_START_PENDING) {
            if (!result->pid)
                return ERROR_INVALID_OWNER;
            error = cowork_identity(service, expected, result);
            if (error)
                return error;
            result->running_pid = result->pid;
            COWORK_STATUS check = {0};
            result->check = "recheck_pid";
            error = cowork_query(service, &check);
            if (error)
                return error;
            if (check.pid != result->pid || check.state != result->state ||
                check.runtime_type != result->runtime_type)
                return ERROR_RETRY;
            SERVICE_STATUS status;
            result->check = "control_stop";
            if (!ControlService(service, SERVICE_CONTROL_STOP, &status)) {
                error = GetLastError();
                if (error != ERROR_SERVICE_NOT_ACTIVE)
                    return error;
            } else {
                result->stop_sent = TRUE;
            }
            result->check = NULL;
        }
        if (GetTickCount64() >= deadline) {
            result->check = "wait_stopped";
            return ERROR_TIMEOUT;
        }
        Sleep(100);
    }
}

static DWORD cowork_service(const wchar_t *expected, BOOL stop, COWORK_STATUS *result) {
    ZeroMemory(result, sizeof(*result));
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) {
        result->check = "open_manager";
        return GetLastError();
    }
    SC_HANDLE service = OpenServiceW(manager, L"CoworkVMService",
                                    SERVICE_QUERY_STATUS | (stop ? SERVICE_STOP | SERVICE_QUERY_CONFIG : 0));
    if (!service && stop && GetLastError() == ERROR_ACCESS_DENIED)
        service = OpenServiceW(manager, L"CoworkVMService", SERVICE_QUERY_STATUS | SERVICE_STOP);
    DWORD error = service ? cowork_control(service, expected, stop, result) : GetLastError();
    if (!service && error == ERROR_SERVICE_DOES_NOT_EXIST)
        error = 0;
    if (!service && error)
        result->check = "open_service";
    if (service)
        CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return error;
}

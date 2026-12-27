#pragma once

#include <windows.h>
#include <fwpmu.h>

typedef struct {
    DWORD version;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    wchar_t image[1024];
} CLAUDE_TAKEOVER_IDENTITY;

typedef struct {
    CLAUDE_TAKEOVER_IDENTITY identity;
    FWP_BYTE_BLOB app_id;
    HANDLE journal, parent, launcher, pipe, root, job, job_changed;
    const wchar_t *image, *package;
    DWORD root_pid, session;
    const char *prepare_stage;
    JOBOBJECT_BASIC_PROCESS_ID_LIST *members;
    DWORD member_capacity, member_count, member_peak, member_growths, member_retries;
    const char *failure_stage;
    BOOL (*scan_cancelled)(void);
} CLAUDE_TAKEOVER;

DWORD ClaudeTakeoverBind(CLAUDE_TAKEOVER *state, const wchar_t *record, const wchar_t *image,
                         const wchar_t *package, HANDLE parent);
DWORD ClaudeTakeoverRead(CLAUDE_TAKEOVER *state, const wchar_t *record);
DWORD ClaudeTakeoverFind(CLAUDE_TAKEOVER *state, BOOL restart, BOOL *active,
                         DWORD (*on_active)(HANDLE));
DWORD ClaudeTakeoverPrepare(CLAUDE_TAKEOVER *state, const wchar_t *folder, unsigned proxy_port);
DWORD ClaudeTakeoverResume(CLAUDE_TAKEOVER *state);
DWORD ClaudeTakeoverHealth(CLAUDE_TAKEOVER *state);
DWORD ClaudeTakeoverScan(CLAUDE_TAKEOVER *state, const wchar_t *folder,
                         DWORD (*cover)(const wchar_t *, BOOL *));
DWORD ClaudeTakeoverSuccessor(CLAUDE_TAKEOVER *state, HANDLE *successor);
DWORD ClaudeTakeoverStop(CLAUDE_TAKEOVER *state);
BOOL ClaudeTakeoverCovered(CLAUDE_TAKEOVER *state, HANDLE process);
DWORD ClaudeTakeoverWorker(CLAUDE_TAKEOVER *state, const wchar_t *folder, DWORD parent, unsigned proxy_port);
void ClaudeTakeoverRelease(CLAUDE_TAKEOVER *state);

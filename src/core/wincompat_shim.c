#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/*
 * Shims for Vista+ APIs that the MinGW-w64 static C++ runtime imports.
 * Each shim dynamically resolves the real function at runtime.
 * On XP/2000/9x, a fallback implementation is provided.
 */

/* Fallback: busy-wait condition variable using event */
typedef struct {
    HANDLE event;
    volatile LONG waiters;
} compat_cv_t;

VOID WINAPI __wrap_InitializeConditionVariable(PCONDITION_VARIABLE cv) {
    typedef VOID (WINAPI *FN)(PCONDITION_VARIABLE);
    static FN pFn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn = (FN)GetProcAddress(h, "InitializeConditionVariable");
    }
    if (pFn) { pFn(cv); return; }

    compat_cv_t *f = (compat_cv_t *)GlobalAlloc(GMEM_FIXED, sizeof(compat_cv_t));
    if (f) {
        f->event = CreateEventA(NULL, TRUE, FALSE, NULL);
        f->waiters = 0;
        cv->Ptr = (PVOID)f;
    } else {
        cv->Ptr = NULL;
    }
}

BOOL WINAPI __wrap_SleepConditionVariableCS(PCONDITION_VARIABLE cv, LPCRITICAL_SECTION cs, DWORD ms) {
    typedef BOOL (WINAPI *FN)(PCONDITION_VARIABLE, LPCRITICAL_SECTION, DWORD);
    static FN pFn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn = (FN)GetProcAddress(h, "SleepConditionVariableCS");
    }
    if (pFn) return pFn(cv, cs, ms);

    compat_cv_t *f = (compat_cv_t *)cv->Ptr;
    if (!f) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }

    InterlockedIncrement(&f->waiters);
    LeaveCriticalSection(cs);
    DWORD result = WaitForSingleObject(f->event, ms);
    EnterCriticalSection(cs);
    if (InterlockedDecrement(&f->waiters) == 0) {
        ResetEvent(f->event);
    }
    return (result == WAIT_OBJECT_0);
}

VOID WINAPI __wrap_WakeConditionVariable(PCONDITION_VARIABLE cv) {
    typedef VOID (WINAPI *FN)(PCONDITION_VARIABLE);
    static FN pFn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn = (FN)GetProcAddress(h, "WakeConditionVariable");
    }
    if (pFn) { pFn(cv); return; }

    compat_cv_t *f = (compat_cv_t *)cv->Ptr;
    if (f) SetEvent(f->event);
}

VOID WINAPI __wrap_WakeAllConditionVariable(PCONDITION_VARIABLE cv) {
    typedef VOID (WINAPI *FN)(PCONDITION_VARIABLE);
    static FN pFn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn = (FN)GetProcAddress(h, "WakeAllConditionVariable");
    }
    if (pFn) { pFn(cv); return; }

    compat_cv_t *f = (compat_cv_t *)cv->Ptr;
    if (f) {
        PulseEvent(f->event);
    }
}

/* --- GetThreadId (XP SP1+) --- */

DWORD WINAPI __wrap_GetThreadId(HANDLE hThread) {
    typedef DWORD (WINAPI *FN)(HANDLE);
    static FN pFn = NULL;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn = (FN)GetProcAddress(h, "GetThreadId");
    }
    if (pFn) return pFn(hThread);

    typedef DWORD (WINAPI *FN2)(HANDLE);
    static FN2 pFn2 = NULL;
    static int tried2 = 0;
    if (!tried2) {
        tried2 = 1;
        HMODULE h = GetModuleHandleA("kernel32");
        if (h) pFn2 = (FN2)GetProcAddress(h, "GetProcessIdOfThread");
    }
    if (pFn2) return pFn2(hThread);
    return 0;
}

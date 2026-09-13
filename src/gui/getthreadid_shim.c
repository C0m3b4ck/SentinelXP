#include <windows.h>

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

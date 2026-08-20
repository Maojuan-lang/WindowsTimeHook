// DotTimeHook.cpp
#include <windows.h>
#include <string>
#include <MinHook.h>

// ==================== 默认目标时间（当配置文件不存在时使用） ====================
#define DEFAULT_YEAR        2024
#define DEFAULT_MONTH       12
#define DEFAULT_DAY         25
#define DEFAULT_HOUR        12
#define DEFAULT_MINUTE      0
#define DEFAULT_SECOND      0
#define DEFAULT_MILLISECOND 0
// =============================================================================

// 原始函数指针
typedef void (WINAPI* GetSystemTime_t)(LPSYSTEMTIME);
typedef void (WINAPI* GetLocalTime_t)(LPSYSTEMTIME);
typedef void (WINAPI* GetSystemTimeAsFileTime_t)(LPFILETIME);
typedef void (WINAPI* GetSystemTimePreciseAsFileTime_t)(LPFILETIME);
typedef BOOL(WINAPI* CreateProcessW_t)(
    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
    BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL(WINAPI* CreateProcessA_t)(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
    BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

GetSystemTime_t                   Original_GetSystemTime = nullptr;
GetLocalTime_t                    Original_GetLocalTime = nullptr;
GetSystemTimeAsFileTime_t         Original_GetSystemTimeAsFileTime = nullptr;
GetSystemTimePreciseAsFileTime_t  Original_GetSystemTimePreciseAsFileTime = nullptr;
CreateProcessW_t                  Original_CreateProcessW = nullptr;
CreateProcessA_t                  Original_CreateProcessA = nullptr;

// 固定的目标时间（UTC 和本地）
static SYSTEMTIME targetLocalTime = { 0 };
static SYSTEMTIME targetUtcTime = { 0 };
static FILETIME   targetFileTime = { 0 };

// 获取当前 DLL 的完整路径
std::wstring GetCurrentDllPath()
{
    wchar_t path[MAX_PATH] = { 0 };
    HMODULE hModule = nullptr;
    GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (LPCWSTR)&GetCurrentDllPath, &hModule);
    GetModuleFileNameW(hModule, path, MAX_PATH);
    return std::wstring(path);
}

// 从配置文件读取目标时间（INI 格式）
void LoadTargetTimeFromConfig()
{
    // 默认使用编译时宏定义
    targetLocalTime.wYear = DEFAULT_YEAR;
    targetLocalTime.wMonth = DEFAULT_MONTH;
    targetLocalTime.wDay = DEFAULT_DAY;
    targetLocalTime.wHour = DEFAULT_HOUR;
    targetLocalTime.wMinute = DEFAULT_MINUTE;
    targetLocalTime.wSecond = DEFAULT_SECOND;
    targetLocalTime.wMilliseconds = DEFAULT_MILLISECOND;

    // 构造配置文件路径：与 DLL 同目录下的 TimeConfig.ini
    std::wstring dllPath = GetCurrentDllPath();
    size_t pos = dllPath.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return; // 无法确定目录
    }
    std::wstring configPath = dllPath.substr(0, pos + 1) + L"TimeConfig.ini";

    // 读取 INI 文件
    int year = GetPrivateProfileIntW(L"Time", L"Year", DEFAULT_YEAR, configPath.c_str());
    int month = GetPrivateProfileIntW(L"Time", L"Month", DEFAULT_MONTH, configPath.c_str());
    int day = GetPrivateProfileIntW(L"Time", L"Day", DEFAULT_DAY, configPath.c_str());
    int hour = GetPrivateProfileIntW(L"Time", L"Hour", DEFAULT_HOUR, configPath.c_str());
    int minute = GetPrivateProfileIntW(L"Time", L"Minute", DEFAULT_MINUTE, configPath.c_str());
    int second = GetPrivateProfileIntW(L"Time", L"Second", DEFAULT_SECOND, configPath.c_str());
    int millisecond = GetPrivateProfileIntW(L"Time", L"Millisecond", DEFAULT_MILLISECOND, configPath.c_str());

    targetLocalTime.wYear = (WORD)year;
    targetLocalTime.wMonth = (WORD)month;
    targetLocalTime.wDay = (WORD)day;
    targetLocalTime.wHour = (WORD)hour;
    targetLocalTime.wMinute = (WORD)minute;
    targetLocalTime.wSecond = (WORD)second;
    targetLocalTime.wMilliseconds = (WORD)millisecond;
}

// 向指定进程注入本 DLL
bool InjectDllToProcess(DWORD processId, const std::wstring& dllPath)
{
    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, processId);
    if (!hProcess) return false;

    size_t dllPathSize = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID pRemoteMem = VirtualAllocEx(hProcess, nullptr, dllPathSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pRemoteMem) {
        CloseHandle(hProcess);
        return false;
    }

    if (!WriteProcessMemory(hProcess, pRemoteMem, dllPath.c_str(), dllPathSize, nullptr)) {
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    LPVOID pLoadLibraryW = (LPVOID)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!pLoadLibraryW) {
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0,
        (LPTHREAD_START_ROUTINE)pLoadLibraryW, pRemoteMem, 0, nullptr);
    if (!hThread) {
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }

    WaitForSingleObject(hThread, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    return (exitCode != 0);
}

// ==================== Hook 函数实现 ====================
void WINAPI Hooked_GetSystemTime(LPSYSTEMTIME lpSystemTime)
{
    if (lpSystemTime) *lpSystemTime = targetUtcTime;
}

void WINAPI Hooked_GetLocalTime(LPSYSTEMTIME lpSystemTime)
{
    if (lpSystemTime) *lpSystemTime = targetLocalTime;
}

void WINAPI Hooked_GetSystemTimeAsFileTime(LPFILETIME lpFileTime)
{
    if (lpFileTime) *lpFileTime = targetFileTime;
}

void WINAPI Hooked_GetSystemTimePreciseAsFileTime(LPFILETIME lpFileTime)
{
    if (lpFileTime) *lpFileTime = targetFileTime;
}

// Hook CreateProcessW，强制挂起创建并注入 DLL
BOOL WINAPI Hooked_CreateProcessW(
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    dwCreationFlags |= CREATE_SUSPENDED;

    BOOL result = Original_CreateProcessW(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation);

    if (result && lpProcessInformation)
    {
        InjectDllToProcess(lpProcessInformation->dwProcessId, GetCurrentDllPath());
        ResumeThread(lpProcessInformation->hThread);
    }
    return result;
}

BOOL WINAPI Hooked_CreateProcessA(
    LPCSTR lpApplicationName,
    LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory,
    LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    dwCreationFlags |= CREATE_SUSPENDED;

    BOOL result = Original_CreateProcessA(
        lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
        bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation);

    if (result && lpProcessInformation)
    {
        InjectDllToProcess(lpProcessInformation->dwProcessId, GetCurrentDllPath());
        ResumeThread(lpProcessInformation->hThread);
    }
    return result;
}

// ==================== 安装所有 Hook ====================
void InstallHooks()
{
    if (MH_Initialize() != MH_OK)
        return;

    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");

    LPVOID pGetSystemTime = GetProcAddress(hKernel32, "GetSystemTime");
    if (pGetSystemTime) {
        MH_CreateHook(pGetSystemTime, &Hooked_GetSystemTime, (LPVOID*)&Original_GetSystemTime);
        MH_EnableHook(pGetSystemTime);
    }

    LPVOID pGetLocalTime = GetProcAddress(hKernel32, "GetLocalTime");
    if (pGetLocalTime) {
        MH_CreateHook(pGetLocalTime, &Hooked_GetLocalTime, (LPVOID*)&Original_GetLocalTime);
        MH_EnableHook(pGetLocalTime);
    }

    LPVOID pGetSystemTimeAsFileTime = GetProcAddress(hKernel32, "GetSystemTimeAsFileTime");
    if (pGetSystemTimeAsFileTime) {
        MH_CreateHook(pGetSystemTimeAsFileTime, &Hooked_GetSystemTimeAsFileTime,
            (LPVOID*)&Original_GetSystemTimeAsFileTime);
        MH_EnableHook(pGetSystemTimeAsFileTime);
    }

    LPVOID pGetSystemTimePreciseAsFileTime = GetProcAddress(hKernel32, "GetSystemTimePreciseAsFileTime");
    if (pGetSystemTimePreciseAsFileTime) {
        MH_CreateHook(pGetSystemTimePreciseAsFileTime, &Hooked_GetSystemTimePreciseAsFileTime,
            (LPVOID*)&Original_GetSystemTimePreciseAsFileTime);
        MH_EnableHook(pGetSystemTimePreciseAsFileTime);
    }

    LPVOID pCreateProcessW = GetProcAddress(hKernel32, "CreateProcessW");
    if (pCreateProcessW) {
        MH_CreateHook(pCreateProcessW, &Hooked_CreateProcessW, (LPVOID*)&Original_CreateProcessW);
        MH_EnableHook(pCreateProcessW);
    }

    LPVOID pCreateProcessA = GetProcAddress(hKernel32, "CreateProcessA");
    if (pCreateProcessA) {
        MH_CreateHook(pCreateProcessA, &Hooked_CreateProcessA, (LPVOID*)&Original_CreateProcessA);
        MH_EnableHook(pCreateProcessA);
    }
}

// ==================== DLL 入口 ====================
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);

        // 1. 从配置文件读取目标时间
        LoadTargetTimeFromConfig();

        // 2. 将本地时间转换为 UTC 时间
        TzSpecificLocalTimeToSystemTime(nullptr, &targetLocalTime, &targetUtcTime);

        // 3. 将 UTC 时间转换为 FILETIME
        SystemTimeToFileTime(&targetUtcTime, &targetFileTime);

        // 4. 安装 Hook
        InstallHooks();
    }
    else if (reason == DLL_PROCESS_DETACH)
    {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
    }
    return TRUE;
}
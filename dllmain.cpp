#include <Windows.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

namespace {

    HMODULE g_module = nullptr;

    void PrintWin32Error(const wchar_t* operation) {
        const DWORD error = GetLastError();
        wchar_t* message = nullptr;

        const DWORD length = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr,
            error,
            0,
            reinterpret_cast<wchar_t*>(&message),
            0,
            nullptr);

        std::wcerr << L"[GbSpy] " << operation << L" failed (" << error << L")";
        if (length != 0 && message != nullptr) {
            std::wcerr << L": " << message;
        }
        else {
            std::wcerr << L'\n';
        }

        if (message != nullptr) {
            LocalFree(message);
        }
    }

    bool OpenConsole() {
        if (!AllocConsole() && GetLastError() != ERROR_ACCESS_DENIED) {
            PrintWin32Error(L"AllocConsole");
            return false;
        }

        FILE* stream = nullptr;
        (void)freopen_s(&stream, "CONOUT$", "w", stdout);
        (void)freopen_s(&stream, "CONOUT$", "w", stderr);
        (void)freopen_s(&stream, "CONIN$", "r", stdin);
        SetConsoleTitleW(L"GbSpy");
        return true;
    }

    void RunWhoAmIPrivileges() {
        wchar_t systemDirectory[MAX_PATH]{};
        const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            PrintWin32Error(L"GetSystemDirectoryW");
            return;
        }

        std::wstring application = systemDirectory;
        application += L"\\whoami.exe";
        std::wstring commandLine = L"\"" + application + L"\" /priv";
        std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
        mutableCommand.push_back(L'\0');

        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};

        std::wcout << L"\n[GbSpy] Running: whoami /priv\n\n";
        if (!CreateProcessW(
            application.c_str(),
            mutableCommand.data(),
            nullptr,
            nullptr,
            TRUE,
            0,
            nullptr,
            nullptr,
            &startup,
            &process)) {
            PrintWin32Error(L"CreateProcessW(whoami.exe)");
            return;
        }

        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD exitCode = 0;
        GetExitCodeProcess(process.hProcess, &exitCode);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        std::wcout << L"\n[GbSpy] whoami exited with code " << exitCode << L".\n";
    }
    void PrintTokenInfo() {
        HANDLE hToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
            PrintWin32Error(L"OpenProcessToken");
            return;
        }

        // --- Identity: who are we? ---
        DWORD size = 0;
        GetTokenInformation(hToken, TokenUser, nullptr, 0, &size);
        std::vector<BYTE> userBuf(size);
        if (GetTokenInformation(hToken, TokenUser, userBuf.data(), size, &size)) {
            auto* tokenUser = reinterpret_cast<TOKEN_USER*>(userBuf.data());
            wchar_t name[256]{}, domain[256]{};
            DWORD nameLen = 256, domainLen = 256;
            SID_NAME_USE use;
            if (LookupAccountSidW(nullptr, tokenUser->User.Sid,
                name, &nameLen, domain, &domainLen, &use)) {
                std::wcout << L"[GbSpy] Running as  : " << domain << L"\\" << name << L"\n";
            }
        }

        // --- Elevation type ---
        TOKEN_ELEVATION_TYPE elevType{};
        DWORD retLen = 0;
        if (GetTokenInformation(hToken, TokenElevationType,
            &elevType, sizeof(elevType), &retLen)) {
            const wchar_t* elevStr =
                elevType == TokenElevationTypeFull ? L"Full (elevated)" :
                elevType == TokenElevationTypeLimited ? L"Limited (split token, UAC)" :
                L"Default (no UAC split)";
            std::wcout << L"[GbSpy] Elevation   : " << elevStr << L"\n";
        }

        // --- Integrity level ---
        GetTokenInformation(hToken, TokenIntegrityLevel, nullptr, 0, &size);
        std::vector<BYTE> ilBuf(size);
        if (GetTokenInformation(hToken, TokenIntegrityLevel,
            ilBuf.data(), size, &size)) {
            auto* tml = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(ilBuf.data());
            DWORD il = *GetSidSubAuthority(tml->Label.Sid,
                *GetSidSubAuthorityCount(tml->Label.Sid) - 1);
            const wchar_t* ilStr =
                il >= SECURITY_MANDATORY_SYSTEM_RID ? L"SYSTEM" :
                il >= SECURITY_MANDATORY_HIGH_RID ? L"High (admin)" :
                il >= SECURITY_MANDATORY_MEDIUM_RID ? L"Medium (standard user)" :
                L"Low";
            std::wcout << L"[GbSpy] IL          : " << ilStr
                << L" (0x" << std::hex << il << std::dec << L")\n";
        }

        // --- Is it actually a SYSTEM token? ---
        BOOL isSystem = FALSE;
        PSID systemSid = nullptr;
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
            0, 0, 0, 0, 0, 0, 0, &systemSid)) {
            CheckTokenMembership(hToken, systemSid, &isSystem);
            FreeSid(systemSid);
        }
        std::wcout << L"[GbSpy] SYSTEM token: " << (isSystem ? L"YES" : L"NO") << L"\n";

        CloseHandle(hToken);
    }
    std::wstring GetModuleDirectory() {
        std::vector<wchar_t> path(512);

        for (;;) {
            const DWORD length = GetModuleFileNameW(
                g_module, path.data(), static_cast<DWORD>(path.size()));
            if (length == 0) {
                PrintWin32Error(L"GetModuleFileNameW");
                return {};
            }
            if (length < path.size() - 1) {
                path.resize(length);
                break;
            }
            path.resize(path.size() * 2);
        }

        const std::wstring fullPath(path.begin(), path.end());
        const size_t separator = fullPath.find_last_of(L"\\/");
        return separator == std::wstring::npos ? L"." : fullPath.substr(0, separator);
    }

    void LoadNSpy() {
        const std::wstring directory = GetModuleDirectory();
        if (directory.empty()) {
            return;
        }

        const std::wstring nSpyPath = directory + L"\\nSpy.dll";
        std::wcout << L"[GbSpy] Loading: " << nSpyPath << L'\n';

        HMODULE nSpy = LoadLibraryExW(
            nSpyPath.c_str(),
            nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (nSpy == nullptr) {
            PrintWin32Error(L"LoadLibraryExW(nSpy.dll)");
            return;
        }

        std::wcout << L"[GbSpy] nSpy.dll loaded at " << nSpy << L".\n";
    }

    DWORD WINAPI WorkerThread(void*) {
        OpenConsole();
        std::wcout << L"[GbSpy] Attached to process " << GetCurrentProcessId() << L"\n";
        PrintTokenInfo();          // ← add this
        RunWhoAmIPrivileges();
        LoadNSpy();
        return 0;
    }

} // namespace

// Matches the call site:
//   (*pFVar2)(&PTR_00499624, puVar3, "f294f6cf-1c23-4540-8171-a062fd4556ea");
//
// arg1: pointer to a global (likely a path/context struct from the launcher)
// arg2: pointer to the app config string data (wchar_t* resolved from the
//       basic_string<> — wide string, caller resolves SSO vs heap)
// arg3: product GUID identifying this app to the TQM monitoring system
extern "C" __declspec(dllexport)
void SetTQMConfig(void* context, const wchar_t* configData, const char* guid) {
    // Ensure console is open — SetTQMConfig may be called before
    // WorkerThread has had a chance to run, so we guard with AllocConsole
    // (ERROR_ACCESS_DENIED just means it already exists, which is fine).
    if (!AllocConsole() && GetLastError() != ERROR_ACCESS_DENIED) {
        PrintWin32Error(L"SetTQMConfig/AllocConsole");
    }

    FILE* stream = nullptr;
    (void)freopen_s(&stream, "CONOUT$", "w", stdout);
    (void)freopen_s(&stream, "CONOUT$", "w", stderr);

    std::wcout << L"\n[GbSpy] SetTQMConfig called:\n";
    std::wcout << L"  context    : " << context << L'\n';

    if (configData != nullptr) {
        std::wcout << L"  configData : " << configData << L'\n';
    }
    else {
        std::wcout << L"  configData : (null)\n";
    }

    if (guid != nullptr) {
        std::wcout << L"  guid       : " << guid << L'\n';
    }
    else {
        std::wcout << L"  guid       : (null)\n";
    }

    // Return cleanly so the launcher believes TQM initialised successfully.
    // The caller checks nothing beyond GetProcAddress succeeding, so this
    // is sufficient to pass the "[Main]InitTQM Success." log check.
}


BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = module;
        DisableThreadLibraryCalls(module);

        HANDLE thread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
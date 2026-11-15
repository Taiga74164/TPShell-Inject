#include "privilege.h"
#include "process.h"
#include "inject.h"
#include "config.h"
#include "util.h"
#include "log.h"

#include <Windows.h>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <optional>

using namespace injector;

namespace
{
    void Pause()
    {
        std::fputws(L"\nPress Enter to exit...", stdout);
        std::fflush(stdout);
        (void)std::getwchar();
    }
}

int wmain(int argc, wchar_t* argv[])
{
    log::Info(L"TPShell-Inject - DLL injector for TPShell/ACE-protected processes");

    const std::filesystem::path exeDir = util::ExeDir();
    const std::filesystem::path configPath = argc > 1 ? std::filesystem::path(argv[1])
                                                      : exeDir / L"injector.ini";

    const std::optional<Config> cfg = LoadOrCreateConfig(configPath);
    if (!cfg)
    {
        Pause();
        return 1;
    }

    if (EnableDebugPrivilege())
        log::Info(L"SeDebugPrivilege enabled");
    else
        log::Warn(L"SeDebugPrivilege not enabled - run as administrator (open may fail)");

    log::Info(L"waiting for: {} (Ctrl+C to cancel)", cfg->processNames);
    const DWORD pid = FindTargetProcess(cfg->processNames);
    if (pid == 0)
    {
        log::Error(L"no process name configured");
        Pause();
        return 1;
    }
    log::Info(L"target pid={}", pid);

    HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!process)
    {
        log::Error(L"OpenProcess failed: {} (need admin / SeDebugPrivilege)", GetLastError());
        Pause();
        return 1;
    }

    bool allOk = true;
    for (const auto& dll : cfg->dlls)
    {
        const std::filesystem::path dllPath = util::Resolve(exeDir, dll);
        if (!std::filesystem::exists(dllPath))
        {
            log::Error(L"dll not found: {}", dllPath.wstring());
            allOk = false;
            continue;
        }

        log::Info(L"injecting {}", dllPath.filename().wstring());
        if (InjectDll(process, pid, dllPath.wstring(), cfg->method))
            log::Info(L"injected {}", dllPath.filename().wstring());
        else
        {
            log::Error(L"failed to inject {}", dllPath.filename().wstring());
            allOk = false;
        }
    }

    CloseHandle(process);

    if (!allOk)
    {
        Pause();
        return 1;
    }

    log::Info(L"done");
    Sleep(5000);
    return 0;
}

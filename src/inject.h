#pragma once

#include <Windows.h>
#include <string>

namespace injector
{
    enum class InjectMethod
    {
        // Manual-map + thread hijack. Defeats the loader hook and remote-thread
        // start-address validation; the one that survives TPShell/ACE.
        Hijack,
        // Manual-map + CreateRemoteThread. Defeats the loader hook only; the
        // start-address check kills it on TPShell. For unprotected targets.
        ManualMap,
    };

    InjectMethod ParseMethod(const std::string& name, InjectMethod fallback);

    // Map dllPath into process and run its entry (DLL_PROCESS_ATTACH). process
    // must be opened PROCESS_ALL_ACCESS; pid is the same process. True if it ran.
    bool InjectDll(HANDLE process, DWORD pid, const std::wstring& dllPath, InjectMethod method);
}

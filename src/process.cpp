#include "process.h"
#include "util.h"
#include "log.h"

#include <TlHelp32.h>
#include <psapi.h>
#include <vector>

#pragma comment(lib, "psapi.lib")

namespace injector
{
    namespace
    {
        bool NameMatches(const std::wstring& exe, const std::vector<std::wstring>& names)
        {
            for (const auto& n : names)
                if (_wcsicmp(exe.c_str(), n.c_str()) == 0)
                    return true;
            return false;
        }

        DWORD WorkingSetMb(DWORD pid)
        {
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!h)
                return 0;
            PROCESS_MEMORY_COUNTERS pmc{};
            DWORD mb = 0;
            if (GetProcessMemoryInfo(h, &pmc, sizeof(pmc)))
                mb = static_cast<DWORD>(pmc.WorkingSetSize / (1024 * 1024));
            CloseHandle(h);
            return mb;
        }

        DWORD ScanOnce(const std::vector<std::wstring>& names)
        {
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == INVALID_HANDLE_VALUE)
                return 0;

            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);

            DWORD bestPid = 0;
            DWORD bestWs = 0;
            if (Process32FirstW(snap, &pe))
            {
                do
                {
                    if (!NameMatches(pe.szExeFile, names))
                        continue;
                    DWORD ws = WorkingSetMb(pe.th32ProcessID);
                    if (bestPid == 0 || ws > bestWs)
                    {
                        bestPid = pe.th32ProcessID;
                        bestWs = ws;
                    }
                } while (Process32NextW(snap, &pe));
            }

            CloseHandle(snap);
            return bestPid;
        }
    }

    DWORD FindTargetProcess(const std::wstring& names)
    {
        std::vector<std::wstring> list = util::SplitList(names);
        if (list.empty())
            return 0;

        for (unsigned polls = 0; ; ++polls)
        {
            DWORD pid = ScanOnce(list);
            if (pid != 0)
                return pid;
            if (polls != 0 && polls % 60 == 0)
                log::Info(L"still waiting for {}", names);
            Sleep(250);
        }
    }
}

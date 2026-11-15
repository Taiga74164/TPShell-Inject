#include "config.h"
#include "util.h"
#include "log.h"

#include <SimpleIni.h>

#include <commdlg.h>

#pragma comment(lib, "comdlg32.lib")

namespace injector
{
    namespace
    {
        std::wstring PickFile(const wchar_t* title, const wchar_t* filter)
        {
            wchar_t buf[MAX_PATH]{};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.lpstrFilter = filter;
            ofn.lpstrFile = buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrTitle = title;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
            return GetOpenFileNameW(&ofn) ? std::wstring(buf) : std::wstring();
        }

        bool CreateConfig(CSimpleIniA& ini, const std::filesystem::path& path)
        {
            log::Warn(L"no config at {} - select the target and DLL", path.wstring());

            const std::wstring exe = PickFile(L"Select the target game executable",
                L"Executable\0*.exe\0All files\0*.*\0");
            if (exe.empty())
            {
                log::Error(L"no executable selected");
                return false;
            }

            const std::wstring dll = PickFile(L"Select the DLL to inject",
                L"DLL\0*.dll\0All files\0*.*\0");
            if (dll.empty())
            {
                log::Error(L"no DLL selected");
                return false;
            }

            const std::wstring procName = std::filesystem::path(exe).filename().wstring();
            ini.SetValue("target", "process", util::Narrow(procName).c_str(),
                "; target process image name(s), ';'-separated");
            ini.SetValue("target", "dll", util::Narrow(dll).c_str(),
                "; DLL(s) to inject, ';'-separated; absolute or relative to the exe");
            ini.SetValue("target", "method", "hijack", "; hijack (default) | manualmap");

            if (ini.SaveFile(path.c_str()) < 0)
                log::Warn(L"could not write {} - using these values for this run only", path.wstring());
            else
                log::Info(L"wrote {}", path.wstring());
            return true;
        }
    }

    std::optional<Config> LoadOrCreateConfig(const std::filesystem::path& path)
    {
        CSimpleIniA ini;
        ini.SetUnicode();
        if (ini.LoadFile(path.c_str()) < 0 && !CreateConfig(ini, path))
            return std::nullopt;

        Config cfg;
        cfg.processNames = util::Widen(ini.GetValue("target", "process", ""));
        if (cfg.processNames.empty())
        {
            log::Error(L"[target] process is not set in {}", path.filename().wstring());
            return std::nullopt;
        }

        cfg.dlls = util::SplitList(util::Widen(ini.GetValue("target", "dll", "")));
        if (cfg.dlls.empty())
        {
            log::Error(L"[target] dll is not set in {}", path.filename().wstring());
            return std::nullopt;
        }

        cfg.method = ParseMethod(ini.GetValue("target", "method", "hijack"), InjectMethod::Hijack);
        return cfg;
    }
}

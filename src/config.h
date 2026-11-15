#pragma once

#include "inject.h"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace injector
{
    struct Config
    {
        std::wstring processNames;       // ';'-separated target image names
        std::vector<std::wstring> dlls;  // absolute, or relative to the exe
        InjectMethod method;
    };

    // Missing file: prompt for the target exe and DLL, then write it. nullopt on
    // cancel or a missing required value (logged).
    std::optional<Config> LoadOrCreateConfig(const std::filesystem::path& path);
}

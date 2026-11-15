#pragma once

#include <Windows.h>
#include <filesystem>
#include <string>
#include <vector>

namespace injector::util
{
    std::filesystem::path ExeDir();

    std::filesystem::path Resolve(const std::filesystem::path& base, const std::wstring& relativeOrAbsolute);

    std::wstring Widen(const char* utf8);
    std::string Narrow(const std::wstring& utf16);

    std::vector<std::wstring> SplitList(const std::wstring& value);
}

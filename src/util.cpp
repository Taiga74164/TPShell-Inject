#include "util.h"

namespace injector::util
{
    std::filesystem::path ExeDir()
    {
        wchar_t buf[MAX_PATH]{};
        GetModuleFileNameW(nullptr, buf, MAX_PATH);
        return std::filesystem::path(buf).parent_path();
    }

    std::filesystem::path Resolve(const std::filesystem::path& base, const std::wstring& relativeOrAbsolute)
    {
        std::filesystem::path path(relativeOrAbsolute);
        return path.is_absolute() ? path : base / path;
    }

    std::wstring Widen(const char* utf8)
    {
        if (!utf8 || !*utf8)
            return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
        std::wstring w(n > 0 ? n - 1 : 0, L'\0');
        if (n > 0)
            MultiByteToWideChar(CP_UTF8, 0, utf8, -1, w.data(), n);
        return w;
    }

    std::string Narrow(const std::wstring& utf16)
    {
        if (utf16.empty())
            return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, utf16.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string s(n > 0 ? n - 1 : 0, '\0');
        if (n > 0)
            WideCharToMultiByte(CP_UTF8, 0, utf16.c_str(), -1, s.data(), n, nullptr, nullptr);
        return s;
    }

    std::vector<std::wstring> SplitList(const std::wstring& value)
    {
        std::vector<std::wstring> out;
        size_t start = 0;
        while (start <= value.size())
        {
            size_t end = value.find(L';', start);
            if (end == std::wstring::npos)
                end = value.size();
            std::wstring item = value.substr(start, end - start);
            size_t a = item.find_first_not_of(L" \t\r\n");
            size_t b = item.find_last_not_of(L" \t\r\n");
            if (a != std::wstring::npos)
                out.push_back(item.substr(a, b - a + 1));
            start = end + 1;
        }
        return out;
    }
}

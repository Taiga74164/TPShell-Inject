#pragma once

#include <chrono>
#include <cstdio>
#include <ctime>
#include <format>
#include <source_location>
#include <string>
#include <type_traits>

#include <Windows.h>

namespace injector::log
{
    enum class Level
    {
        debug,
        info,
        warn,
        error
    };

    struct Style
    {
        const wchar_t* label;
        WORD color;
    };

    inline Style StyleFor(Level level)
    {
        switch (level)
        {
        case Level::debug: return { L"DEBUG", FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY };
        case Level::info:  return { L"INFO ", FOREGROUND_GREEN | FOREGROUND_INTENSITY };
        case Level::warn:  return { L"WARN ", FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY };
        case Level::error: return { L"ERROR", FOREGROUND_RED | FOREGROUND_INTENSITY };
        }
        return { L"LOG  ", FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE };
    }

    inline const char* BaseName(const char* path)
    {
        const char* base = path;
        for (const char* p = path; *p; ++p)
            if (*p == '\\' || *p == '/')
                base = p + 1;
        return base;
    }

    inline void Write(Level level, const std::source_location& loc, const std::wstring& msg)
    {
        const Style style = StyleFor(level);
        const bool diag = level == Level::warn || level == Level::error;
        std::FILE* out = diag ? stderr : stdout;

        std::tm tm{};
        const std::time_t raw = std::time(nullptr);
        localtime_s(&tm, &raw);

        std::fwprintf(out, L"[%02d:%02d:%02d] [", tm.tm_hour, tm.tm_min, tm.tm_sec);

        // SetConsoleTextAttribute acts on the console immediately, so flush the
        // buffered stream first to keep the colored label in the right place.
        const HANDLE console = GetStdHandle(diag ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        CONSOLE_SCREEN_BUFFER_INFO info{};
        const bool colored = GetConsoleScreenBufferInfo(console, &info) != 0;
        if (colored)
        {
            std::fflush(out);
            SetConsoleTextAttribute(console, style.color);
        }
        std::fwprintf(out, L"%s", style.label);
        if (colored)
        {
            std::fflush(out);
            SetConsoleTextAttribute(console, info.wAttributes);
        }

        std::fwprintf(out, L"] [%hs:%u] %s\n", BaseName(loc.file_name()), loc.line(), msg.c_str());
    }

    template<class... A>
    struct FmtLoc
    {
        std::wformat_string<A...> fmt;
        std::source_location loc;

        template<class T>
        consteval FmtLoc(const T& f, std::source_location l = std::source_location::current())
            : fmt(f), loc(l) {}
    };

    template<class... A>
    void Debug(FmtLoc<std::type_identity_t<A>...> fmt, A&&... args)
    {
        Write(Level::debug, fmt.loc, std::vformat(fmt.fmt.get(), std::make_wformat_args(args...)));
    }

    template<class... A>
    void Info(FmtLoc<std::type_identity_t<A>...> fmt, A&&... args)
    {
        Write(Level::info, fmt.loc, std::vformat(fmt.fmt.get(), std::make_wformat_args(args...)));
    }

    template<class... A>
    void Warn(FmtLoc<std::type_identity_t<A>...> fmt, A&&... args)
    {
        Write(Level::warn, fmt.loc, std::vformat(fmt.fmt.get(), std::make_wformat_args(args...)));
    }

    template<class... A>
    void Error(FmtLoc<std::type_identity_t<A>...> fmt, A&&... args)
    {
        Write(Level::error, fmt.loc, std::vformat(fmt.fmt.get(), std::make_wformat_args(args...)));
    }
}

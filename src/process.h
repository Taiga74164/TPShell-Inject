#pragma once

#include <Windows.h>
#include <string>

namespace injector
{
    // Find a process by one of several ';'-separated names, preferring the
    // largest working set when several match. Waits indefinitely for a match;
    // returns 0 only if names is empty.
    DWORD FindTargetProcess(const std::wstring& names);
}

#pragma once

namespace injector
{
    // SeDebugPrivilege lets us open a TPShell process whose self-DACL otherwise
    // denies more than PROCESS_QUERY_LIMITED_INFORMATION. Needs an elevated token.
    bool EnableDebugPrivilege();
}

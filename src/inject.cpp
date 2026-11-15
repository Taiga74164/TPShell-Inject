#include "inject.h"
#include "log.h"

#include <Windows.h>
#include <TlHelp32.h>
#include <fstream>
#include <vector>
#include <cstdint>

namespace injector
{
    namespace
    {
        struct Mapped
        {
            uint64_t base = 0;
            uint64_t entry = 0;
        };

        std::vector<uint8_t> ReadFile(const std::wstring& path)
        {
            std::ifstream f(path, std::ios::binary | std::ios::ate);
            if (!f)
                return {};
            std::streamsize size = f.tellg();
            f.seekg(0);
            std::vector<uint8_t> buf(static_cast<size_t>(size));
            f.read(reinterpret_cast<char*>(buf.data()), size);
            return buf;
        }

        DWORD SectionProtect(DWORD ch)
        {
            bool x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
            bool w = (ch & IMAGE_SCN_MEM_WRITE) != 0;
            if (x && w)
                return PAGE_EXECUTE_READWRITE;
            if (x)
                return PAGE_EXECUTE_READ;
            if (w)
                return PAGE_READWRITE;
            return PAGE_READONLY;
        }

        void ApplyRelocations(uint8_t* image, IMAGE_NT_HEADERS64* nt, uint64_t delta)
        {
            auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            if (dir.Size == 0 || delta == 0)
                return;

            uint32_t offset = 0;
            while (offset < dir.Size)
            {
                auto* block = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image + dir.VirtualAddress + offset);
                if (block->SizeOfBlock == 0)
                    break;

                uint32_t count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                auto* entries = reinterpret_cast<WORD*>(block + 1);
                for (uint32_t i = 0; i < count; ++i)
                {
                    WORD type = entries[i] >> 12;
                    WORD off = entries[i] & 0x0FFF;
                    if (type == IMAGE_REL_BASED_DIR64)
                    {
                        auto* patch = reinterpret_cast<uint64_t*>(image + block->VirtualAddress + off);
                        *patch += delta;
                    }
                }
                offset += block->SizeOfBlock;
            }
        }

        bool ResolveImports(uint8_t* image, IMAGE_NT_HEADERS64* nt)
        {
            auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            if (dir.Size == 0)
                return true;

            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image + dir.VirtualAddress);
            for (; desc->Name != 0; ++desc)
            {
                const char* dllName = reinterpret_cast<const char*>(image + desc->Name);
                HMODULE mod = GetModuleHandleA(dllName);
                if (!mod)
                    mod = LoadLibraryA(dllName);
                if (!mod)
                {
                    log::Error(L"import: cannot load dependency {}",
                        std::wstring(dllName, dllName + strlen(dllName)));
                    return false;
                }

                uint32_t nameTable = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
                auto* names = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + nameTable);
                auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + desc->FirstThunk);

                for (; names->u1.AddressOfData != 0; ++names, ++iat)
                {
                    FARPROC proc = nullptr;
                    if (names->u1.Ordinal & IMAGE_ORDINAL_FLAG64)
                    {
                        proc = GetProcAddress(mod,
                            reinterpret_cast<LPCSTR>(IMAGE_ORDINAL64(names->u1.Ordinal)));
                    }
                    else
                    {
                        auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                            image + names->u1.AddressOfData);
                        proc = GetProcAddress(mod, byName->Name);
                    }
                    if (!proc)
                        return false;
                    iat->u1.Function = reinterpret_cast<uint64_t>(proc);
                }
            }
            return true;
        }

        bool WriteMem(HANDLE process, uint64_t addr, const void* data, size_t size)
        {
            SIZE_T written = 0;
            return WriteProcessMemory(process, reinterpret_cast<void*>(addr), data, size, &written)
                && written == size;
        }

        Mapped MapImage(HANDLE process, const std::wstring& dllPath)
        {
            std::vector<uint8_t> raw = ReadFile(dllPath);
            if (raw.size() < sizeof(IMAGE_DOS_HEADER))
            {
                log::Error(L"cannot read dll: {}", dllPath);
                return {};
            }

            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(raw.data());
            if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            {
                log::Error(L"not a PE file");
                return {};
            }
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE
                || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
            {
                log::Error(L"not an x64 PE image");
                return {};
            }

            uint32_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
            uint64_t preferred = nt->OptionalHeader.ImageBase;

            uint64_t base = reinterpret_cast<uint64_t>(VirtualAllocEx(process,
                reinterpret_cast<void*>(preferred), sizeOfImage,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!base)
                base = reinterpret_cast<uint64_t>(VirtualAllocEx(process, nullptr, sizeOfImage,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!base)
            {
                log::Error(L"VirtualAllocEx failed: {}", GetLastError());
                return {};
            }

            uint64_t delta = base - preferred;

            std::vector<uint8_t> image(sizeOfImage, 0);
            memcpy(image.data(), raw.data(), nt->OptionalHeader.SizeOfHeaders);

            auto* section = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
            {
                if (section[i].SizeOfRawData == 0)
                    continue;
                memcpy(image.data() + section[i].VirtualAddress,
                    raw.data() + section[i].PointerToRawData,
                    section[i].SizeOfRawData);
            }

            auto* ntLocal = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
            ApplyRelocations(image.data(), ntLocal, delta);
            if (!ResolveImports(image.data(), ntLocal))
                return {};

            if (!WriteMem(process, base, image.data(), sizeOfImage))
            {
                log::Error(L"WriteProcessMemory(image) failed: {}", GetLastError());
                return {};
            }

            for (WORD i = 0; i < ntLocal->FileHeader.NumberOfSections; ++i)
            {
                DWORD size = (std::max)(section[i].Misc.VirtualSize, section[i].SizeOfRawData);
                if (size == 0)
                    continue;
                DWORD old = 0;
                VirtualProtectEx(process, reinterpret_cast<void*>(base + section[i].VirtualAddress),
                    size, SectionProtect(section[i].Characteristics), &old);
            }

            Mapped m;
            m.base = base;
            m.entry = base + ntLocal->OptionalHeader.AddressOfEntryPoint;
            FlushInstructionCache(process, reinterpret_cast<void*>(base), sizeOfImage);
            return m;
        }

        void AppendU64(std::vector<uint8_t>& v, uint64_t value)
        {
            for (int i = 0; i < 8; ++i)
                v.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
        }

        // Register-preserving trampoline for a hijacked thread: save GPRs+flags,
        // write a 1-byte marker (so the injector confirms this thread ran, not
        // another), align the stack, call entry(base, DLL_PROCESS_ATTACH, 0),
        // restore, then jmp back to the thread's original RIP.
        std::vector<uint8_t> BuildTrampoline(uint64_t entry, uint64_t base, uint64_t origRip,
                                             uint64_t marker)
        {
            std::vector<uint8_t> t;
            const uint8_t push[] = { 0x9c, 0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,
                                     0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
                                     0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57 };
            t.insert(t.end(), push, push + sizeof(push));

            t.push_back(0x48); t.push_back(0xb8); AppendU64(t, marker); // mov rax, marker
            t.push_back(0xc6); t.push_back(0x00); t.push_back(0x01);    // mov byte [rax], 1

            const uint8_t prologue[] = { 0x48, 0x89, 0xe3,             // mov rbx, rsp
                                         0x48, 0x83, 0xe4, 0xf0,       // and rsp, -16
                                         0x48, 0x83, 0xec, 0x20 };     // sub rsp, 0x20
            t.insert(t.end(), prologue, prologue + sizeof(prologue));

            t.push_back(0x48); t.push_back(0xb9); AppendU64(t, base);  // mov rcx, base
            const uint8_t mid[] = { 0xba, 0x01, 0x00, 0x00, 0x00,      // mov edx, 1
                                    0x4d, 0x31, 0xc0 };                // xor r8, r8
            t.insert(t.end(), mid, mid + sizeof(mid));
            t.push_back(0x48); t.push_back(0xb8); AppendU64(t, entry); // mov rax, entry
            t.push_back(0xff); t.push_back(0xd0);                      // call rax
            t.push_back(0x48); t.push_back(0x89); t.push_back(0xdc);   // mov rsp, rbx

            const uint8_t pop[] = { 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c,
                                    0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58,
                                    0x5f, 0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x58, 0x9d };
            t.insert(t.end(), pop, pop + sizeof(pop));

            const uint8_t jmp[] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 }; // jmp [rip+0]
            t.insert(t.end(), jmp, jmp + sizeof(jmp));
            AppendU64(t, origRip);
            return t;
        }

        std::vector<DWORD> EnumThreads(DWORD pid)
        {
            std::vector<DWORD> tids;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap == INVALID_HANDLE_VALUE)
                return tids;
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            if (Thread32First(snap, &te))
            {
                do
                {
                    if (te.th32OwnerProcessID == pid)
                        tids.push_back(te.th32ThreadID);
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
            return tids;
        }

        uint32_t ReadMarker(HANDLE process, uint64_t marker)
        {
            uint32_t value = 0;
            SIZE_T read = 0;
            ReadProcessMemory(process, reinterpret_cast<void*>(marker), &value, 4, &read);
            return value;
        }

        bool RunViaHijack(HANDLE process, DWORD pid, uint64_t base, uint64_t entry)
        {
            uint64_t marker = reinterpret_cast<uint64_t>(VirtualAllocEx(process, nullptr, 0x1000,
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!marker)
                return false;
            uint32_t zero = 0;
            WriteMem(process, marker, &zero, 4);

            std::vector<DWORD> threads = EnumThreads(pid);
            const size_t maxThreads = 10;

            for (size_t i = 0; i < threads.size() && i < maxThreads; ++i)
            {
                HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT
                    | THREAD_SUSPEND_RESUME, FALSE, threads[i]);
                if (!th)
                    continue;
                if (SuspendThread(th) == static_cast<DWORD>(-1))
                {
                    CloseHandle(th);
                    continue;
                }

                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (!GetThreadContext(th, &ctx))
                {
                    ResumeThread(th);
                    CloseHandle(th);
                    continue;
                }
                uint64_t origRip = ctx.Rip;

                std::vector<uint8_t> tramp = BuildTrampoline(entry, base, origRip, marker);
                uint64_t taddr = reinterpret_cast<uint64_t>(VirtualAllocEx(process, nullptr,
                    tramp.size(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
                if (!taddr)
                {
                    ResumeThread(th);
                    CloseHandle(th);
                    continue;
                }
                WriteMem(process, taddr, tramp.data(), tramp.size());
                DWORD old = 0;
                VirtualProtectEx(process, reinterpret_cast<void*>(taddr), tramp.size(),
                    PAGE_EXECUTE_READ, &old);
                FlushInstructionCache(process, reinterpret_cast<void*>(taddr), tramp.size());

                ctx.Rip = taddr;
                if (!SetThreadContext(th, &ctx))
                {
                    ResumeThread(th);
                    CloseHandle(th);
                    continue;
                }
                ResumeThread(th);
                log::Debug(L"hijacked tid={} (orig_rip 0x{:x}, tramp 0x{:x})",
                    threads[i], origRip, taddr);

                bool ran = false;
                for (int poll = 0; poll < 60; ++poll)
                {
                    if (ReadMarker(process, marker) != 0)
                    {
                        ran = true;
                        break;
                    }
                    Sleep(30);
                }
                if (ran)
                {
                    CloseHandle(th);
                    return true;
                }

                // Thread never reached the trampoline; restore its RIP before the next.
                if (SuspendThread(th) != static_cast<DWORD>(-1))
                {
                    if (ReadMarker(process, marker) == 0)
                    {
                        ctx.Rip = origRip;
                        SetThreadContext(th, &ctx);
                    }
                    ResumeThread(th);
                }
                CloseHandle(th);
                if (ReadMarker(process, marker) != 0)
                    return true;
                log::Warn(L"tid={} parked; restored, trying next", threads[i]);
            }
            return false;
        }

        bool RunViaRemoteThread(HANDLE process, uint64_t base, uint64_t entry)
        {
            // mov edx,1; xor r8,r8; sub rsp,0x28; mov rax,entry; call rax;
            // add rsp,0x28; xor eax,eax; ret   (rcx already = base from the thread arg)
            std::vector<uint8_t> stub = { 0xba, 0x01, 0x00, 0x00, 0x00,
                                          0x4d, 0x31, 0xc0,
                                          0x48, 0x83, 0xec, 0x28,
                                          0x48, 0xb8 };
            AppendU64(stub, entry);
            const uint8_t tail[] = { 0xff, 0xd0, 0x48, 0x83, 0xc4, 0x28, 0x31, 0xc0, 0xc3 };
            stub.insert(stub.end(), tail, tail + sizeof(tail));

            uint64_t addr = reinterpret_cast<uint64_t>(VirtualAllocEx(process, nullptr, stub.size(),
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (!addr)
                return false;
            WriteMem(process, addr, stub.data(), stub.size());
            DWORD old = 0;
            VirtualProtectEx(process, reinterpret_cast<void*>(addr), stub.size(),
                PAGE_EXECUTE_READ, &old);
            FlushInstructionCache(process, reinterpret_cast<void*>(addr), stub.size());

            HANDLE th = CreateRemoteThread(process, nullptr, 0,
                reinterpret_cast<LPTHREAD_START_ROUTINE>(addr),
                reinterpret_cast<void*>(base), 0, nullptr);
            if (!th)
                return false;
            WaitForSingleObject(th, 10000);
            DWORD code = 0;
            GetExitCodeThread(th, &code);
            CloseHandle(th);
            log::Debug(L"remote thread exit code 0x{:x}", code);
            return true;
        }
    }

    InjectMethod ParseMethod(const std::string& name, InjectMethod fallback)
    {
        if (name == "hijack")
            return InjectMethod::Hijack;
        if (name == "manualmap" || name == "manual_map")
            return InjectMethod::ManualMap;
        return fallback;
    }

    bool InjectDll(HANDLE process, DWORD pid, const std::wstring& dllPath, InjectMethod method)
    {
        Mapped m = MapImage(process, dllPath);
        if (m.base == 0)
            return false;
        log::Info(L"mapped base=0x{:x} entry=0x{:x}", m.base, m.entry);

        if (method == InjectMethod::Hijack)
            return RunViaHijack(process, pid, m.base, m.entry);
        return RunViaRemoteThread(process, m.base, m.entry);
    }
}

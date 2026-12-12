/*
 * ARM64EC: [ffs-walk] trace. Names the system export whose ARM64EC body was
 * read as x64 code when a 64-bit program faults on a wild read.
 *
 * Copyright 2026 Madeira contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* Included by signal_arm64ec.c (ARM64EC only). Log only: changes nothing the
 * program can see.
 *
 * A 64-bit program that disassembles a system export starts at the export's
 * x64 fast-forward sequence (mov rax,rsp; mov [rax+20h],rbx; push rbp;
 * pop rbp; jmp <body>) and, following the jmp, lands in ARM64 code. If the
 * first ARM64 instruction happens to decode as an x86 call/jmp (for example
 * `mov x8,x0` = e8 03 00 aa = call rel32), the walker follows it to an
 * address that has nothing to do with the module and reads there (Overwatch 2
 * "Wall A": kernelbase VirtualProtect, 15 bytes read at kernelbase - 0x1b5193ec).
 *
 * With MADEIRA_FFS_WALK_TRACE=1 every read fault of a 64-bit program is
 * checked against that pattern: all FFS thunks of the loaded system DLLs
 * are scanned, and any export whose body's first instruction, read as x86
 * call/jmp/jmp short, lands within 15 bytes of the fault address is logged
 * by name. A fault that matches nothing gets a "no match" line (first few).
 * At most FFS_WALK_MAX_SCANS faults are checked per process (rev 2); faults at
 * an address inside a loaded module are skipped and do not count.
 *
 * Limits: only the first x86 instruction of the body is decoded, and a walk
 * that lands on mapped memory does not fault, so it is not seen. The offline
 * tool tools/ffs-walk/ffs_walk.py does the full walk for a set of DLLs.
 *
 * The switch is read once, from load_arm64ec_module(); nothing here reads the
 * environment. Default off.
 */

LONG madeira_ffs_walk_trace = 0;   /* set by loader.c: madeira_ffs_walk_trace_init() */

#define FFS_WALK_MAX_MATCH   64
#define FFS_WALK_MAX_NOMATCH 24
#define FFS_WALK_MAX_MODULES 512
#define FFS_WALK_MAX_SCANS   2048   /* rev 2: total scans per process, match or not */

static const BYTE ffs_walk_prefix[10] = { 0x48,0x8b,0xc4, 0x48,0x89,0x58,0x20, 0x55, 0x5d, 0xe9 };

static const char *ffs_walk_export_name( const BYTE *base, DWORD rva )
{
    const IMAGE_EXPORT_DIRECTORY *exp;
    const DWORD *names, *functions;
    const WORD *ordinals;
    ULONG size;
    DWORD i, j;

    if (!(exp = RtlImageDirectoryEntryToData( (HMODULE)base, TRUE, IMAGE_DIRECTORY_ENTRY_EXPORT, &size )))
        return "?";
    names = (const DWORD *)(base + exp->AddressOfNames);
    ordinals = (const WORD *)(base + exp->AddressOfNameOrdinals);
    functions = (const DWORD *)(base + exp->AddressOfFunctions);
    for (i = 0; i < exp->NumberOfFunctions; i++)
    {
        if (functions[i] != rva) continue;
        for (j = 0; j < exp->NumberOfNames; j++)
            if (ordinals[j] == i) return (const char *)base + names[j];
        return "(by ordinal)";
    }
    return "(not exported)";
}

static BOOL ffs_walk_system_dll( const LDR_DATA_TABLE_ENTRY *mod )
{
    /* Only Wine's own DLLs: a game image may have unreadable pages. */
    static const WCHAR sysdir[] = L"C:\\windows\\system32\\";
    static const WCHAR sysx64[] = L"C:\\windows\\sysx64\\";
    const WCHAR *p = mod->FullDllName.Buffer;
    unsigned int len = mod->FullDllName.Length / sizeof(WCHAR);

    if (!p) return FALSE;
    if (len > ARRAY_SIZE(sysdir) - 1 && !wcsnicmp( p, sysdir, ARRAY_SIZE(sysdir) - 1 )) return TRUE;
    if (len > ARRAY_SIZE(sysx64) - 1 && !wcsnicmp( p, sysx64, ARRAY_SIZE(sysx64) - 1 )) return TRUE;
    return FALSE;
}

static void ffs_walk_trace_check( const EXCEPTION_RECORD *rec, const CONTEXT *c )
{
    static LONG n_match, n_nomatch, n_scans, busy;
    LDR_DATA_TABLE_ENTRY *rip_mod = NULL;
    PEB_LDR_DATA *ldr;
    LIST_ENTRY *head, *entry;
    ULONG_PTR addr;
    unsigned int count = 0, thunks = 0, mods = 0, found = 0;

    if (!madeira_ffs_walk_trace) return;
    if (rec->ExceptionCode != STATUS_ACCESS_VIOLATION || rec->NumberParameters < 2) return;
    if (rec->ExceptionInformation[0]) return;                      /* reads only */
    addr = rec->ExceptionInformation[1];
    if (addr < 0x10000) return;                                    /* NULL-ish: never a walk target */
    /* rev 2: hard stop. Each check scans every system DLL's thunks, so the number of scans
     * is capped whatever they find; after that the trace costs one compare per fault. */
    if (n_scans >= FFS_WALK_MAX_SCANS || n_match >= FFS_WALK_MAX_MATCH) return;
    /* a fault inside a loaded module (a game's own protected pages) is not a wild walk target */
    if (!LdrFindEntryForAddress( (void *)addr, &rip_mod )) return;
    rip_mod = NULL;
    if (!(ldr = NtCurrentTeb()->Peb->LdrData)) return;
    if (InterlockedCompareExchange( &busy, 1, 0 )) return;         /* one at a time; the rest are skipped */
    if (InterlockedIncrement( &n_scans ) == FFS_WALK_MAX_SCANS)
        ERR( "[ffs-walk] v2 scan limit %u reached: later read faults are not checked\n", FFS_WALK_MAX_SCANS );

    head = &ldr->InMemoryOrderModuleList;
    for (entry = head->Flink; entry && entry != head && count < FFS_WALK_MAX_MODULES; entry = entry->Flink, count++)
    {
        const LDR_DATA_TABLE_ENTRY *mod = CONTAINING_RECORD( entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks );
        const BYTE *base = mod->DllBase, *sec_start = NULL, *p, *end;
        const IMAGE_NT_HEADERS *nt;
        const IMAGE_SECTION_HEADER *sec;
        SIZE_T image_size, sec_size = 0;
        unsigned int i;

        if (!base || !ffs_walk_system_dll( mod )) continue;
        if (!(nt = RtlImageNtHeader( (HMODULE)base ))) continue;
        image_size = nt->OptionalHeader.SizeOfImage;
        sec = IMAGE_FIRST_SECTION( nt );
        for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
        {
            if (memcmp( sec->Name, ".hexpthk", 8 )) continue;
            sec_start = base + sec->VirtualAddress;
            sec_size = sec->Misc.VirtualSize;
            break;
        }
        if (!sec_start || sec_size < 14 || sec->VirtualAddress + sec_size > image_size) continue;
        mods++;
        end = sec_start + sec_size - 14;
        for (p = sec_start; p <= end; p++)
        {
            const BYTE *body, *target;
            LONG rel;

            if (*p != 0x48 || memcmp( p, ffs_walk_prefix, sizeof(ffs_walk_prefix) )) continue;
            memcpy( &rel, p + 10, sizeof(rel) );
            body = p + 14 + rel;
            thunks++;
            if (body < base || body + 8 > base + image_size) { p += 13; continue; }
            if (body[0] == 0xe8 || body[0] == 0xe9)
            {
                memcpy( &rel, body + 1, sizeof(rel) );
                target = body + 5 + rel;
            }
            else if (body[0] == 0xeb) target = body + 2 + (signed char)body[1];
            else { p += 13; continue; }
            if (addr >= (ULONG_PTR)target && addr - (ULONG_PTR)target < 15)
            {
                found++;
                if (InterlockedIncrement( &n_match ) <= FFS_WALK_MAX_MATCH)
                    ERR( "[ffs-walk] v2 MATCH read of %p = %s!%s read as x64 code: thunk rva 0x%lx -> "
                         "ARM64EC body rva 0x%lx bytes %02x %02x %02x %02x %02x %02x %02x %02x decode as x86 "
                         "%s to %p (module base %p)\n",
                         (void *)addr, debugstr_w( mod->BaseDllName.Buffer ),
                         ffs_walk_export_name( base, p - base ), (unsigned long)(p - base),
                         (unsigned long)(body - base), body[0], body[1], body[2], body[3], body[4], body[5],
                         body[6], body[7], body[0] == 0xe8 ? "call" : "jmp", target, base );
            }
            p += 13;
        }
    }

    if (found || InterlockedIncrement( &n_nomatch ) <= FFS_WALK_MAX_NOMATCH)
    {
        const WCHAR *name = L"(no module)";
        ULONG_PTR rva = c->Rip;

        if (!LdrFindEntryForAddress( (void *)(ULONG_PTR)c->Rip, &rip_mod ) && rip_mod->BaseDllName.Buffer)
        {
            name = rip_mod->BaseDllName.Buffer;
            rva = c->Rip - (ULONG_PTR)rip_mod->DllBase;
        }
        ERR( "[ffs-walk] v2 %s read of %p by %s+0x%lx on thread %04lx (%u thunks in %u system DLLs checked)\n",
             found ? "the matched" : "no match:", (void *)addr, debugstr_w( name ), (unsigned long)rva,
             (unsigned long)GetCurrentThreadId(), thunks, mods );
    }
    InterlockedExchange( &busy, 0 );
}

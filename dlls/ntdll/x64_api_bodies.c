/*
 * ARM64EC: real x64 bodies for exports whose code x64 programs read
 *
 * Copyright 2026 camhawk (Madeira)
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

/* Included by loader.c (ARM64EC only), after cs_x64_fastpath.c, whose helpers it uses
 * (x64_fp_find_ffs, X64_FFS_SIZE).
 *
 * madeira [x64-bodies] v2 (env MADEIRA_X64_API_BODIES, default off; set in a game's own file).
 *
 * WHY. An x64 program that disassembles a system function sees, in our ARM64EC builtins, the
 * export's fast-forward sequence (mov rax,rsp; mov [rax+20h],rbx; push rbp; pop rbp; jmp rel32)
 * and behind the jmp ARM64 code. Overwatch 2's loader follows the jmp of kernelbase
 * VirtualProtect and keeps decoding as x86. Our VirtualProtect starts with "mov x8, x0" =
 * e8 03 00 aa, then e4: as x86 that is "call rel32" to kernelbase - 0x1B5193EC (0.2.181), and
 * the loader reads 15 bytes there: "AV READ of 70CED96C14" at Overwatch_loader+0xf03a09
 * (ow2-0.2.182-ipad-bnet-2026-11-29). On Windows and on x86_64 Wine the function is x64 code
 * that ends in ntdll's syscall stub.
 *
 * WHAT. With the switch on, the 14 bytes of VirtualProtect's x64 entry become the start of a
 * real x64 function (sub rsp,38h; mov [rsp+48h],rdx; jmp rest) and the rest of the function
 * does what kernelbase VirtualProtect does -> VirtualProtectEx( GetCurrentProcess() ) ->
 * set_ntstatus( NtProtectVirtualMemory ): it calls ntdll's x64 NtProtectVirtualMemory entry
 * (the "mov r10,rcx; mov eax,nr; ... syscall" stub our ntdll already exports), and on a
 * non-zero status sets the last error from RtlNtStatusToDosError and returns FALSE.
 * This changes what x64 code sees and runs; it answers no check on the program's behalf.
 *
 * WHY v2 (v1 broke build 194, RE Requiem at 3 s). v1 kept the fast-forward bytes and only
 * changed the jmp's rel32 to the x64 body. But arm64x_check_call (signal_arm64ec.c, the
 * "check for fast-forward sequence" block) answers every ARM64EC caller that reaches the
 * export by pointer with "thunk + 14 + rel32" as NATIVE code, without looking at the EC
 * bitmap, exactly as Windows does. So the x64 body got run as ARM64: "insn=38ec8348"
 * (= 48 83 ec 38, sub rsp,38h) in the 194 RE Requiem log bbb45f94. v2 leaves no
 * fast-forward bytes behind: the entry no longer matches that check (nor FEX's ExitToX64
 * bypass, nor the ff 25 jmp check), so ARM64EC callers by pointer take the exit thunk and run
 * the x64 function in the emulator. ARM64EC importers bound through the redirection metadata
 * still call the EC function directly.
 *
 *   2  rest of the function inside kernelbase, in the linker's padding after .hexpthk on its
 *      last 4K page, so the jmp stays inside the module (falls back to 1 when there is no
 *      room or the bytes are not padding)
 *   1  rest of the function in a page of its own within rel32 reach of kernelbase
 *   unset / anything else: off, nothing is touched.
 *
 * Not carried over from the EC function: the Win9x old_prot NULL case (GetVersion() bit 31) and
 * the [vp-trace] log lines of MADEIRA_TERM_TRACE.
 */

/* The export's 14 bytes (X64_FFS_SIZE). rel32 at +10 is filled in at install. */
static const BYTE x64_body_vp_entry[] =
{
    0x48,0x83,0xec,0x38,                      /* 00 sub rsp, 38h */
    0x48,0x89,0x54,0x24,0x48,                 /* 04 mov [rsp+48h], rdx     size (home slot) */
    0xe9,0x00,0x00,0x00,0x00,                 /* 09 jmp rest */
};
#define X64_BODY_VP_ENTRY_REL 10
C_ASSERT( sizeof(x64_body_vp_entry) == 14 );

static const BYTE x64_body_vp_rest[] =
{
    0x48,0x89,0x4c,0x24,0x40,                 /* 00 mov [rsp+40h], rcx     addr (home slot) */
    0x4c,0x89,0x4c,0x24,0x20,                 /* 05 mov [rsp+20h], r9      old_prot, 5th argument */
    0x45,0x89,0xc1,                           /* 0a mov r9d, r8d           new_prot */
    0x4c,0x8d,0x44,0x24,0x48,                 /* 0d lea r8, [rsp+48h]      &size */
    0x48,0x8d,0x54,0x24,0x40,                 /* 12 lea rdx, [rsp+40h]     &addr */
    0x48,0x83,0xc9,0xff,                      /* 17 or rcx, -1             GetCurrentProcess() */
    0xff,0x15,0x27,0x00,0x00,0x00,            /* 1b call [rip+27h]         slot 48h: NtProtectVirtualMemory */
    0x85,0xc0,                                /* 21 test eax, eax */
    0x75,0x0a,                                /* 23 jnz fail               set_ntstatus: any non-zero status fails */
    0xb8,0x01,0x00,0x00,0x00,                 /* 25 mov eax, 1 */
    0x48,0x83,0xc4,0x38,                      /* 2a add rsp, 38h */
    0xc3,                                     /* 2e ret */
    0x89,0xc1,                                /* 2f fail: mov ecx, eax */
    0xff,0x15,0x19,0x00,0x00,0x00,            /* 31 call [rip+19h]         slot 50h: RtlNtStatusToDosError */
    0x65,0x89,0x04,0x25,0x68,0x00,0x00,0x00,  /* 37 mov gs:[68h], eax      TEB LastErrorValue */
    0x31,0xc0,                                /* 3f xor eax, eax */
    0x48,0x83,0xc4,0x38,                      /* 41 add rsp, 38h */
    0xc3,                                     /* 45 ret */
    0xcc,0xcc,                                /* 46 */
    0,0,0,0,0,0,0,0,                          /* 48 x64 entry of ntdll NtProtectVirtualMemory */
    0,0,0,0,0,0,0,0,                          /* 50 x64 entry of ntdll RtlNtStatusToDosError */
};
#define X64_BODY_VP_NT_SLOT  0x48
#define X64_BODY_VP_ERR_SLOT 0x50
#define X64_BODY_VP_CODE_END 0x46
/* Byte offsets checked against an assembler listing and run on an x86-64 host
 * (pending-prs/x64-api-bodies/host-test). */
C_ASSERT( sizeof(x64_body_vp_rest) == 0x58 );

/* unwind data for the page of mode 1. The frame is already allocated when the rest of the
 * function starts, so: version 1, prolog 0 bytes, one code: +0 UWOP_ALLOC_SMALL 38h */
static const BYTE x64_body_vp_unwind[] = { 0x01, 0x00, 0x01, 0x00, 0x00, 0x62, 0x00, 0x00 };
#define X64_BODY_PAGE_UNWIND 0x80
#define X64_BODY_PAGE_RTF    0x90

/* The address an x64 importer is bound to: the export's own entry, no forwarders. */
static BYTE *x64_body_export( HMODULE module, const char *name )
{
    const IMAGE_EXPORT_DIRECTORY *exp;
    const DWORD *names, *functions;
    const WORD *ordinals;
    ULONG size;
    DWORD i, rva;

    if (!module) return NULL;
    if (!(exp = RtlImageDirectoryEntryToData( module, TRUE, IMAGE_DIRECTORY_ENTRY_EXPORT, &size ))) return NULL;
    names = (const DWORD *)((const BYTE *)module + exp->AddressOfNames);
    ordinals = (const WORD *)((const BYTE *)module + exp->AddressOfNameOrdinals);
    functions = (const DWORD *)((const BYTE *)module + exp->AddressOfFunctions);
    for (i = 0; i < exp->NumberOfNames; i++)
    {
        if (strcmp( (const char *)module + names[i], name )) continue;
        if (ordinals[i] >= exp->NumberOfFunctions) return NULL;
        rva = functions[ordinals[i]];
        if (!rva) return NULL;
        if (rva >= (const BYTE *)exp - (const BYTE *)module &&
            rva < (const BYTE *)exp - (const BYTE *)module + size) return NULL;   /* forwarder */
        return (BYTE *)module + rva;
    }
    return NULL;
}

static BOOL x64_body_rel32_ok( const BYTE *from_end, const BYTE *to )
{
    LONG_PTR d = to - from_end;
    return d >= -(LONG_PTR)0x7ff00000 && d <= (LONG_PTR)0x7ff00000;
}

/* mode 1: a page of our own within rel32 reach of `near` */
static BYTE *x64_body_alloc_near( const BYTE *near )
{
    ULONG_PTR base = (ULONG_PTR)near & ~(ULONG_PTR)0xffff, delta;
    unsigned int dir;

    for (delta = 0x01000000; delta <= 0x70000000; delta += 0x01000000)
    {
        for (dir = 0; dir < 2; dir++)
        {
            void *addr = (void *)(dir ? base + delta : base - delta);
            SIZE_T size = 0x1000;

            if (!dir && base <= delta + 0x10000) continue;
            if (!NtAllocateVirtualMemory( GetCurrentProcess(), &addr, 0, &size,
                                          MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE ))
            {
                if (x64_body_rel32_ok( near + X64_FFS_SIZE, addr )) return addr;
                size = 0;
                NtFreeVirtualMemory( GetCurrentProcess(), &addr, &size, MEM_RELEASE );
            }
        }
    }
    return NULL;
}

/* mode 2: the linker's padding (all 00 or all cc) after .hexpthk's VirtualSize on its last 4K page */
static BYTE *x64_body_module_slack( HMODULE module, SIZE_T need )
{
    const IMAGE_NT_HEADERS *nt = RtlImageNtHeader( module );
    const IMAGE_SECTION_HEADER *sec;
    unsigned int i;
    SIZE_T n;

    if (!nt) return NULL;
    sec = IMAGE_FIRST_SECTION( nt );
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
    {
        ULONG end, start, page_end;
        BYTE *p;

        if (strncmp( (const char *)sec->Name, ".hexpthk", IMAGE_SIZEOF_SHORT_NAME )) continue;
        end = sec->VirtualAddress + sec->Misc.VirtualSize;
        start = (end + 15) & ~15u;
        page_end = (end + 0xfff) & ~0xfffu;
        if (start + need > page_end) return NULL;
        p = (BYTE *)module + start;
        if (p[0] != 0x00 && p[0] != 0xcc) return NULL;
        for (n = 1; n < need; n++) if (p[n] != p[0]) return NULL;
        return p;
    }
    return NULL;
}

/* Write `len` bytes of code at `dst` in already mapped memory. */
static BOOL x64_body_write( BYTE *dst, const void *src, SIZE_T len )
{
    void *addr = dst;
    SIZE_T size = len;
    ULONG old, tmp;
    NTSTATUS status;

    if ((status = NtProtectVirtualMemory( GetCurrentProcess(), &addr, &size, PAGE_EXECUTE_READWRITE, &old )))
    {
        ERR( "[x64-bodies] protect %p -> rwx failed %lx\n", dst, status );
        return FALSE;
    }
    memcpy( dst, src, len );
    addr = dst; size = len;
    /* iOS: syncs the pool copy. Always back to an executable protection, so the emulator's
     * executable ranges cover bytes past the section's VirtualSize too (mode 2). */
    if (!(old & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
        old = PAGE_EXECUTE_READ;
    NtProtectVirtualMemory( GetCurrentProcess(), &addr, &size, old, &tmp );
    NtFlushInstructionCache( GetCurrentProcess(), dst, len );
    return !memcmp( dst, src, len );
}

static void madeira_x64_api_bodies_install(void)
{
    /* Real x64 body for kernelbase VirtualProtect, for 64-bit programs that read system code.
     * Default off. 2: the function's code is inside kernelbase; 1: it continues in a page of
     * its own near kernelbase. Read when a 64-bit program starts. */
    static const WCHAR nameW[] = L"MADEIRA_X64_API_BODIES";
    UNICODE_STRING nm, val, us;
    WCHAR buf[8];
    HMODULE ntdll = NULL, kernelbase = NULL;
    BYTE rest[sizeof(x64_body_vp_rest)], entry[sizeof(x64_body_vp_entry)];
    BYTE *ffs, *nt_stub, *err_entry, *dst = NULL;
    void *ec = NULL;
    unsigned int mode, asked;
    LONG rel;

    RtlInitUnicodeString( &nm, nameW );
    val.Buffer = buf; val.Length = 0; val.MaximumLength = sizeof(buf);
    if (RtlQueryEnvironmentVariable_U( NULL, &nm, &val ) || val.Length != sizeof(WCHAR)) return;
    if (buf[0] == '1') mode = 1;
    else if (buf[0] == '2') mode = 2;
    else return;
    asked = mode;

    RtlInitUnicodeString( &us, L"ntdll.dll" );
    LdrGetDllHandle( NULL, 0, &us, &ntdll );
    RtlInitUnicodeString( &us, L"kernelbase.dll" );
    LdrGetDllHandle( NULL, 0, &us, &kernelbase );

    ffs = x64_fp_find_ffs( kernelbase, "VirtualProtect", &ec );
    nt_stub = x64_body_export( ntdll, "NtProtectVirtualMemory" );
    err_entry = x64_body_export( ntdll, "RtlNtStatusToDosError" );
    /* the x64 view of an ntdll syscall: mov r10, rcx; mov eax, nr */
    if (nt_stub && (nt_stub[0] != 0x4c || nt_stub[1] != 0x8b || nt_stub[2] != 0xd1 || nt_stub[3] != 0xb8))
    {
        ERR( "[x64-bodies] NtProtectVirtualMemory at %p is not an x64 syscall stub (%02x %02x %02x %02x)\n",
             nt_stub, nt_stub[0], nt_stub[1], nt_stub[2], nt_stub[3] );
        nt_stub = NULL;
    }
    if (!ffs || !nt_stub || !err_entry)
    {
        ERR( "[x64-bodies] v2 not installed: kernelbase=%p VirtualProtect ffs=%p NtProtectVirtualMemory=%p "
             "RtlNtStatusToDosError=%p\n", kernelbase, ffs, nt_stub, err_entry );
        return;
    }

    memcpy( rest, x64_body_vp_rest, sizeof(rest) );
    memcpy( rest + X64_BODY_VP_NT_SLOT, &nt_stub, sizeof(nt_stub) );
    memcpy( rest + X64_BODY_VP_ERR_SLOT, &err_entry, sizeof(err_entry) );

    if (mode == 2)
    {
        if (!(dst = x64_body_module_slack( kernelbase, sizeof(rest) )) ||
            !x64_body_rel32_ok( ffs + X64_FFS_SIZE, dst ))
        {
            ERR( "[x64-bodies] v2 mode 2: no %u padding bytes after kernelbase .hexpthk on its last page, "
                 "using a page of its own (mode 1)\n", (unsigned int)sizeof(rest) );
            dst = NULL;
            mode = 1;
        }
        else if (!x64_body_write( dst, rest, sizeof(rest) ))
        {
            /* nothing points at these bytes yet; the export still reads as before */
            ERR( "[x64-bodies] v2 not installed: mode 2, writing the code at %p failed\n", dst );
            return;
        }
    }
    if (mode == 1)
    {
        RUNTIME_FUNCTION rtf;
        void *page;
        SIZE_T size = 0x1000;
        ULONG old;

        if (!(dst = x64_body_alloc_near( ffs )))
        {
            ERR( "[x64-bodies] v2 not installed: mode 1, no free page within 2 GB of %p\n", ffs );
            return;
        }
        memset( dst, 0xcc, 0x1000 );
        memcpy( dst, rest, sizeof(rest) );
        memcpy( dst + X64_BODY_PAGE_UNWIND, x64_body_vp_unwind, sizeof(x64_body_vp_unwind) );
        rtf.BeginAddress = 0;
        rtf.EndAddress = X64_BODY_VP_CODE_END;
        rtf.UnwindData = X64_BODY_PAGE_UNWIND;
        memcpy( dst + X64_BODY_PAGE_RTF, &rtf, sizeof(rtf) );
        page = dst;
        NtProtectVirtualMemory( GetCurrentProcess(), &page, &size, PAGE_EXECUTE_READ, &old );
        NtFlushInstructionCache( GetCurrentProcess(), dst, 0x1000 );
        RtlAddFunctionTable( (RUNTIME_FUNCTION *)(dst + X64_BODY_PAGE_RTF), 1, (ULONG_PTR)dst );
    }

    /* The whole 14-byte entry in one write, last: no fast-forward bytes are left, so neither
     * arm64x_check_call nor the emulator's ExitToX64 bypass treats the jmp target as ARM64EC. */
    memcpy( entry, x64_body_vp_entry, sizeof(entry) );
    rel = (LONG)(dst - (ffs + X64_FFS_SIZE));
    memcpy( entry + X64_BODY_VP_ENTRY_REL, &rel, sizeof(rel) );
    if (!x64_body_write( ffs, entry, sizeof(entry) ))
    {
        ERR( "[x64-bodies] v2 FAILED: VirtualProtect entry %p not written (%02x %02x %02x %02x now)\n",
             ffs, ffs[0], ffs[1], ffs[2], ffs[3] );
        return;
    }
    ERR( "[x64-bodies] v2 installed mode=%u (asked %u): kernelbase VirtualProtect entry=%p (ec %p) -> x64 code %p%s, "
         "NtProtectVirtualMemory=%p RtlNtStatusToDosError=%p (off: remove env.MADEIRA_X64_API_BODIES)\n",
         mode, asked, ffs, ec, dst, mode == 2 ? " inside kernelbase" : " in its own page", nt_stub, err_entry );
}

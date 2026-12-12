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
 * (flag, x64_fp_find_ffs, x64_fp_in_section, X64_FFS_SIZE).
 *
 * madeira [x64-bodies] (env MADEIRA_X64_API_BODIES, default off; set in a game's own file).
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
 * WHAT. With the switch on, VirtualProtect's fast-forward sequence keeps its bytes except the
 * jmp's rel32, which now points at an x64 body with the same behaviour as kernelbase
 * VirtualProtect -> VirtualProtectEx( GetCurrentProcess() ) -> set_ntstatus(
 * NtProtectVirtualMemory ): it calls ntdll's x64 NtProtectVirtualMemory entry (the
 * "mov r10,rcx; mov eax,nr; ... syscall" stub our ntdll already exports), and on a non-zero
 * status sets the last error from RtlNtStatusToDosError and returns FALSE.
 * This changes what x64 code sees and runs; it answers no check on the program's behalf.
 *
 *   1  body in a page of its own within rel32 reach of kernelbase (the proven way to add x64
 *      code: the same allocate + protect + flush cs_x64_fastpath.c uses)
 *   2  body inside kernelbase, in the unused bytes after .hexpthk on its last 4K page, so the
 *      jmp stays inside the module. Not installed if they do not fit or are not zero.
 *   unset / anything else: off, nothing is touched.
 *
 * Not carried over from the EC function: the Win9x old_prot NULL case (GetVersion() bit 31) and
 * the [vp-trace] log lines of MADEIRA_TERM_TRACE. ARM64EC callers keep the EC function.
 */

static const BYTE x64_body_virtualprotect[] =
{
    0x48,0x83,0xec,0x38,                      /* 00 sub rsp, 38h */
    0x48,0x89,0x54,0x24,0x48,                 /* 04 mov [rsp+48h], rdx     size (home slot) */
    0x48,0x89,0x4c,0x24,0x40,                 /* 09 mov [rsp+40h], rcx     addr (home slot) */
    0x4c,0x89,0x4c,0x24,0x20,                 /* 0e mov [rsp+20h], r9      old_prot, 5th argument */
    0x45,0x89,0xc1,                           /* 13 mov r9d, r8d           new_prot */
    0x4c,0x8d,0x44,0x24,0x48,                 /* 16 lea r8, [rsp+48h]      &size */
    0x48,0x8d,0x54,0x24,0x40,                 /* 1b lea rdx, [rsp+40h]     &addr */
    0x48,0x83,0xc9,0xff,                      /* 20 or rcx, -1             GetCurrentProcess() */
    0xff,0x15,0x26,0x00,0x00,0x00,            /* 24 call [rip+26h]         slot 50h: NtProtectVirtualMemory */
    0x85,0xc0,                                /* 2a test eax, eax */
    0x75,0x0a,                                /* 2c jnz fail               set_ntstatus: any non-zero status fails */
    0xb8,0x01,0x00,0x00,0x00,                 /* 2e mov eax, 1 */
    0x48,0x83,0xc4,0x38,                      /* 33 add rsp, 38h */
    0xc3,                                     /* 37 ret */
    0x89,0xc1,                                /* 38 fail: mov ecx, eax */
    0xff,0x15,0x18,0x00,0x00,0x00,            /* 3a call [rip+18h]         slot 58h: RtlNtStatusToDosError */
    0x65,0x89,0x04,0x25,0x68,0x00,0x00,0x00,  /* 40 mov gs:[68h], eax      TEB LastErrorValue */
    0x31,0xc0,                                /* 48 xor eax, eax */
    0x48,0x83,0xc4,0x38,                      /* 4a add rsp, 38h */
    0xc3,                                     /* 4e ret */
    0xcc,                                     /* 4f */
    0,0,0,0,0,0,0,0,                          /* 50 x64 entry of ntdll NtProtectVirtualMemory */
    0,0,0,0,0,0,0,0,                          /* 58 x64 entry of ntdll RtlNtStatusToDosError */
};
#define X64_BODY_VP_NT_SLOT  0x50
#define X64_BODY_VP_ERR_SLOT 0x58
#define X64_BODY_VP_CODE_END 0x4f
/* Byte offsets checked against an assembler listing (clang -c, llvm-objdump). */
C_ASSERT( sizeof(x64_body_virtualprotect) == 0x60 );

/* unwind data for the page of mode 1: version 1, prolog 4 bytes, one code: +4 UWOP_ALLOC_SMALL 38h */
static const BYTE x64_body_vp_unwind[] = { 0x01, 0x04, 0x01, 0x00, 0x04, 0x62, 0x00, 0x00 };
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

/* mode 2: the zero bytes after .hexpthk's VirtualSize on its last 4K page */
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
        for (n = 0; n < need; n++) if (p[n]) return NULL;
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
    NtProtectVirtualMemory( GetCurrentProcess(), &addr, &size, old, &tmp );  /* iOS: syncs the pool copy */
    NtFlushInstructionCache( GetCurrentProcess(), dst, len );
    return !memcmp( dst, src, len );
}

static void madeira_x64_api_bodies_install(void)
{
    /* Real x64 body for kernelbase VirtualProtect, for 64-bit programs that read system code.
     * Default off. 1: the body is in a page of its own near kernelbase; 2: the body is inside
     * kernelbase. Read when a 64-bit program starts. */
    static const WCHAR nameW[] = L"MADEIRA_X64_API_BODIES";
    UNICODE_STRING nm, val, us;
    WCHAR buf[8];
    HMODULE ntdll = NULL, kernelbase = NULL;
    BYTE body[sizeof(x64_body_virtualprotect)];
    BYTE *ffs, *nt_stub, *err_entry, *dst = NULL;
    void *ec = NULL;
    unsigned int mode;
    LONG rel;

    RtlInitUnicodeString( &nm, nameW );
    val.Buffer = buf; val.Length = 0; val.MaximumLength = sizeof(buf);
    if (RtlQueryEnvironmentVariable_U( NULL, &nm, &val ) || val.Length != sizeof(WCHAR)) return;
    if (buf[0] == '1') mode = 1;
    else if (buf[0] == '2') mode = 2;
    else return;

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
        ERR( "[x64-bodies] v1 not installed: kernelbase=%p VirtualProtect ffs=%p NtProtectVirtualMemory=%p "
             "RtlNtStatusToDosError=%p\n", kernelbase, ffs, nt_stub, err_entry );
        return;
    }

    memcpy( body, x64_body_virtualprotect, sizeof(body) );
    memcpy( body + X64_BODY_VP_NT_SLOT, &nt_stub, sizeof(nt_stub) );
    memcpy( body + X64_BODY_VP_ERR_SLOT, &err_entry, sizeof(err_entry) );

    if (mode == 2)
    {
        if (!(dst = x64_body_module_slack( kernelbase, sizeof(body) )) ||
            !x64_body_rel32_ok( ffs + X64_FFS_SIZE, dst ))
        {
            ERR( "[x64-bodies] v1 not installed: mode 2, no %u zero bytes after kernelbase .hexpthk on its "
                 "last page (try MADEIRA_X64_API_BODIES = 1)\n", (unsigned int)sizeof(body) );
            return;
        }
        if (!x64_body_write( dst, body, sizeof(body) ))
        {
            ERR( "[x64-bodies] v1 not installed: mode 2, writing the body at %p failed\n", dst );
            return;
        }
    }
    else
    {
        RUNTIME_FUNCTION rtf;
        void *page;
        SIZE_T size = 0x1000;
        ULONG old;

        if (!(dst = x64_body_alloc_near( ffs )))
        {
            ERR( "[x64-bodies] v1 not installed: mode 1, no free page within 2 GB of %p\n", ffs );
            return;
        }
        memset( dst, 0xcc, 0x1000 );
        memcpy( dst, body, sizeof(body) );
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

    /* Same fast-forward bytes as before, new jmp target. Nothing else in the export changes. */
    rel = (LONG)(dst - (ffs + X64_FFS_SIZE));
    if (!x64_body_write( ffs + 10, &rel, sizeof(rel) ))
    {
        ERR( "[x64-bodies] v1 FAILED: VirtualProtect ffs=%p rel32 not written; export left as it reads now\n", ffs );
        return;
    }
    ERR( "[x64-bodies] v1 installed mode=%u: kernelbase VirtualProtect ffs=%p (ec %p) -> x64 body %p%s, "
         "NtProtectVirtualMemory=%p RtlNtStatusToDosError=%p (off: remove env.MADEIRA_X64_API_BODIES)\n",
         mode, ffs, ec, dst, mode == 2 ? " inside kernelbase" : " in its own page", nt_stub, err_entry );
}

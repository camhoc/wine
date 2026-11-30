/*
 * dbgcore.dll stub (Madeira, dbgcore-optin)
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

/* Windows 8+ dbghelp.dll forwards MiniDumpWriteDump and MiniDumpReadDumpStream to
 * dbgcore.dll. A game that ships Microsoft's dbghelp.dll (Unreal Engine 5's crash
 * code does) then needs a dbgcore.dll, or every call through the forward raises a
 * delay-load exception (c06d007f): DR. MATBEN (Steam 2907670) took 15,360 of them
 * and died of a stack overflow (0xC00000FD).
 *
 * This stub does not write a dump: both calls fail cleanly. It must NOT forward to
 * dbghelp.dll: in such a game "dbghelp.dll" is the game's own copy, whose export
 * forwards back here, so a forward would loop.
 *
 * Opt-in only: the farm ships it as dbgcore-optin.dll, and a session links it in
 * as system32\dbgcore.dll only with "dbgcore = stub" in madeira.cfg or the game's
 * own lines (app/Madeira/WineProcessBridge.m, madeira_link_dbgcore). */

#include <stdarg.h>

#include "windef.h"
#include "winbase.h"
#include "winerror.h"
#include "winver.h"
#include "dbghelp.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(dbgcore);

/* MiniDumpWriteDump reports failure as an HRESULT in the last error. */
#define DBGCORE_NOT_SUPPORTED HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)

BOOL WINAPI MiniDumpWriteDump( HANDLE process, DWORD pid, HANDLE file, MINIDUMP_TYPE type,
                               PMINIDUMP_EXCEPTION_INFORMATION exception,
                               PMINIDUMP_USER_STREAM_INFORMATION user_stream,
                               PMINIDUMP_CALLBACK_INFORMATION callback )
{
    static LONG warned;

    if (!InterlockedExchange( &warned, 1 ))
        ERR( "[dbgcore] stub: MiniDumpWriteDump(pid %04lx, type %#x) not written "
             "(dbgcore = stub; Madeira writes no minidumps)\n", pid, type );
    SetLastError( DBGCORE_NOT_SUPPORTED );
    return FALSE;
}

BOOL WINAPI MiniDumpReadDumpStream( PVOID base, ULONG index, PMINIDUMP_DIRECTORY *dir,
                                    PVOID *stream, ULONG *size )
{
    TRACE( "(%p, %lu, %p, %p, %p)\n", base, index, dir, stream, size );
    if (dir) *dir = NULL;
    if (stream) *stream = NULL;
    if (size) *size = 0;
    SetLastError( DBGCORE_NOT_SUPPORTED );
    return FALSE;
}

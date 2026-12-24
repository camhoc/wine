/*
 * Nt time functions.
 *
 * RtlTimeToTimeFields, RtlTimeFieldsToTime and defines are taken from ReactOS and
 * adapted to wine with special permissions of the author. This code is
 * Copyright 2002 Rex Jolliff (rex@lvcablemodem.com)
 *
 * Copyright 1999 Juergen Schmied
 * Copyright 2007 Dmitry Timoshkov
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

#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <limits.h>
#include <time.h>

#include "ntstatus.h"
#include "windef.h"
#include "winternl.h"
#include "ddk/wdm.h"
#include "wine/exception.h"
#include "wine/debug.h"
#include "ntdll_misc.h"

WINE_DEFAULT_DEBUG_CHANNEL(ntdll);

#define TICKSPERSEC        10000000
#define TICKSPERMSEC       10000
#define SECSPERDAY         86400
#define SECSPERHOUR        3600
#define SECSPERMIN         60
#define MINSPERHOUR        60
#define HOURSPERDAY        24
#define EPOCHWEEKDAY       1  /* Jan 1, 1601 was Monday */
#define DAYSPERWEEK        7
#define MONSPERYEAR        12
#define DAYSPERQUADRICENTENNIUM (365 * 400 + 97)
#define DAYSPERNORMALQUADRENNIUM (365 * 4 + 1)

/* 1601 to 1970 is 369 years plus 89 leap days */
#define SECS_1601_TO_1970  ((369 * 365 + 89) * (ULONGLONG)SECSPERDAY)
#define TICKS_1601_TO_1970 (SECS_1601_TO_1970 * TICKSPERSEC)
/* 1601 to 1980 is 379 years plus 91 leap days */
#define SECS_1601_TO_1980  ((379 * 365 + 91) * (ULONGLONG)SECSPERDAY)
#define TICKS_1601_TO_1980 (SECS_1601_TO_1980 * TICKSPERSEC)


static const int MonthLengths[2][MONSPERYEAR] =
{
	{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 },
	{ 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }
};

static inline BOOL IsLeapYear(int Year)
{
    return Year % 4 == 0 && (Year % 100 != 0 || Year % 400 == 0);
}


/******************************************************************************
 *       RtlTimeToTimeFields [NTDLL.@]
 *
 * Convert a time into a TIME_FIELDS structure.
 *
 * PARAMS
 *   liTime     [I] Time to convert.
 *   TimeFields [O] Destination for the converted time.
 *
 * RETURNS
 *   Nothing.
 */
VOID WINAPI RtlTimeToTimeFields(
	const LARGE_INTEGER *liTime,
	PTIME_FIELDS TimeFields)
{
	int SecondsInDay;
        long int cleaps, years, yearday, months;
	long int Days;
	LONGLONG Time;

	/* Extract millisecond from time and convert time into seconds */
	TimeFields->Milliseconds =
            (CSHORT) (( liTime->QuadPart % TICKSPERSEC) / TICKSPERMSEC);
	Time = liTime->QuadPart / TICKSPERSEC;

	/* The native version of RtlTimeToTimeFields does not take leap seconds
	 * into account */

	/* Split the time into days and seconds within the day */
	Days = Time / SECSPERDAY;
	SecondsInDay = Time % SECSPERDAY;

	/* compute time of day */
	TimeFields->Hour = (CSHORT) (SecondsInDay / SECSPERHOUR);
	SecondsInDay = SecondsInDay % SECSPERHOUR;
	TimeFields->Minute = (CSHORT) (SecondsInDay / SECSPERMIN);
	TimeFields->Second = (CSHORT) (SecondsInDay % SECSPERMIN);

	/* compute day of week */
	TimeFields->Weekday = (CSHORT) ((EPOCHWEEKDAY + Days) % DAYSPERWEEK);

        /* compute year, month and day of month. */
        cleaps=( 3 * ((4 * Days + 1227) / DAYSPERQUADRICENTENNIUM) + 3 ) / 4;
        Days += 28188 + cleaps;
        years = (20 * Days - 2442) / (5 * DAYSPERNORMALQUADRENNIUM);
        yearday = Days - (years * DAYSPERNORMALQUADRENNIUM)/4;
        months = (64 * yearday) / 1959;
        /* the result is based on a year starting on March.
         * To convert take 12 from Januari and Februari and
         * increase the year by one. */
        if( months < 14 ) {
            TimeFields->Month = months - 1;
            TimeFields->Year = years + 1524;
        } else {
            TimeFields->Month = months - 13;
            TimeFields->Year = years + 1525;
        }
        /* calculation of day of month is based on the wonderful
         * sequence of INT( n * 30.6): it reproduces the 
         * 31-30-31-30-31-31 month lengths exactly for small n's */
        TimeFields->Day = yearday - (1959 * months) / 64 ;
        return;
}

/******************************************************************************
 *       RtlTimeFieldsToTime [NTDLL.@]
 *
 * Convert a TIME_FIELDS structure into a time.
 *
 * PARAMS
 *   ftTimeFields [I] TIME_FIELDS structure to convert.
 *   Time         [O] Destination for the converted time.
 *
 * RETURNS
 *   Success: TRUE.
 *   Failure: FALSE.
 */
BOOLEAN WINAPI RtlTimeFieldsToTime(
	PTIME_FIELDS tfTimeFields,
	PLARGE_INTEGER Time)
{
        int month, year, cleaps, day;

	/* FIXME: normalize the TIME_FIELDS structure here */
        /* No, native just returns 0 (error) if the fields are not */
        if( tfTimeFields->Milliseconds< 0 || tfTimeFields->Milliseconds > 999 ||
                tfTimeFields->Second < 0 || tfTimeFields->Second > 59 ||
                tfTimeFields->Minute < 0 || tfTimeFields->Minute > 59 ||
                tfTimeFields->Hour < 0 || tfTimeFields->Hour > 23 ||
                tfTimeFields->Month < 1 || tfTimeFields->Month > 12 ||
                tfTimeFields->Day < 1 ||
                tfTimeFields->Day > MonthLengths
                    [ tfTimeFields->Month ==2 || IsLeapYear(tfTimeFields->Year)]
                    [ tfTimeFields->Month - 1] ||
                tfTimeFields->Year < 1601 )
            return FALSE;

        /* now calculate a day count from the date
         * First start counting years from March. This way the leap days
         * are added at the end of the year, not somewhere in the middle.
         * Formula's become so much less complicate that way.
         * To convert: add 12 to the month numbers of Jan and Feb, and 
         * take 1 from the year */
        if(tfTimeFields->Month < 3) {
            month = tfTimeFields->Month + 13;
            year = tfTimeFields->Year - 1;
        } else {
            month = tfTimeFields->Month + 1;
            year = tfTimeFields->Year;
        }
        cleaps = (3 * (year / 100) + 3) / 4;   /* nr of "century leap years"*/
        day =  (36525 * year) / 100 - cleaps + /* year * dayperyr, corrected */
                 (1959 * month) / 64 +         /* months * daypermonth */
                 tfTimeFields->Day -          /* day of the month */
                 584817 ;                      /* zero that on 1601-01-01 */
        /* done */
        
        Time->QuadPart = (((((LONGLONG) day * HOURSPERDAY +
            tfTimeFields->Hour) * MINSPERHOUR +
            tfTimeFields->Minute) * SECSPERMIN +
            tfTimeFields->Second ) * 1000 +
            tfTimeFields->Milliseconds ) * TICKSPERMSEC;

        return TRUE;
}


/******************************************************************************
 *        RtlLocalTimeToSystemTime [NTDLL.@]
 *
 * Convert a local time into system time.
 *
 * PARAMS
 *   LocalTime  [I] Local time to convert.
 *   SystemTime [O] Destination for the converted time.
 *
 * RETURNS
 *   Success: STATUS_SUCCESS.
 *   Failure: An NTSTATUS error code indicating the problem.
 */
NTSTATUS WINAPI RtlLocalTimeToSystemTime( const LARGE_INTEGER *LocalTime,
                                          PLARGE_INTEGER SystemTime)
{
    SYSTEM_TIMEOFDAY_INFORMATION info;

    TRACE("(%p, %p)\n", LocalTime, SystemTime);

    NtQuerySystemInformation( SystemTimeOfDayInformation, &info, sizeof(info), NULL );
    SystemTime->QuadPart = LocalTime->QuadPart + info.TimeZoneBias.QuadPart;
    return STATUS_SUCCESS;
}

/******************************************************************************
 *       RtlSystemTimeToLocalTime [NTDLL.@]
 *
 * Convert a system time into a local time.
 *
 * PARAMS
 *   SystemTime [I] System time to convert.
 *   LocalTime  [O] Destination for the converted time.
 *
 * RETURNS
 *   Success: STATUS_SUCCESS.
 *   Failure: An NTSTATUS error code indicating the problem.
 */
NTSTATUS WINAPI RtlSystemTimeToLocalTime( const LARGE_INTEGER *SystemTime,
                                          PLARGE_INTEGER LocalTime )
{
    SYSTEM_TIMEOFDAY_INFORMATION info;

    TRACE("(%p, %p)\n", SystemTime, LocalTime);

    NtQuerySystemInformation( SystemTimeOfDayInformation, &info, sizeof(info), NULL );
    LocalTime->QuadPart = SystemTime->QuadPart - info.TimeZoneBias.QuadPart;
    return STATUS_SUCCESS;
}

/******************************************************************************
 *       RtlTimeToSecondsSince1970 [NTDLL.@]
 *
 * Convert a time into a count of seconds since 1970.
 *
 * PARAMS
 *   Time    [I] Time to convert.
 *   Seconds [O] Destination for the converted time.
 *
 * RETURNS
 *   Success: TRUE.
 *   Failure: FALSE, if the resulting value will not fit in a DWORD.
 */
BOOLEAN WINAPI RtlTimeToSecondsSince1970( const LARGE_INTEGER *Time, LPDWORD Seconds )
{
    ULONGLONG tmp = Time->QuadPart / TICKSPERSEC - SECS_1601_TO_1970;
    if (tmp > 0xffffffff) return FALSE;
    *Seconds = tmp;
    return TRUE;
}

/******************************************************************************
 *       RtlTimeToSecondsSince1980 [NTDLL.@]
 *
 * Convert a time into a count of seconds since 1980.
 *
 * PARAMS
 *   Time    [I] Time to convert.
 *   Seconds [O] Destination for the converted time.
 *
 * RETURNS
 *   Success: TRUE.
 *   Failure: FALSE, if the resulting value will not fit in a DWORD.
 */
BOOLEAN WINAPI RtlTimeToSecondsSince1980( const LARGE_INTEGER *Time, LPDWORD Seconds )
{
    ULONGLONG tmp = Time->QuadPart / TICKSPERSEC - SECS_1601_TO_1980;
    if (tmp > 0xffffffff) return FALSE;
    *Seconds = tmp;
    return TRUE;
}

/******************************************************************************
 *       RtlSecondsSince1970ToTime [NTDLL.@]
 *
 * Convert a count of seconds since 1970 to a time.
 *
 * PARAMS
 *   Seconds [I] Time to convert.
 *   Time    [O] Destination for the converted time.
 *
 * RETURNS
 *   Nothing.
 */
void WINAPI RtlSecondsSince1970ToTime( DWORD Seconds, LARGE_INTEGER *Time )
{
    Time->QuadPart = Seconds * (ULONGLONG)TICKSPERSEC + TICKS_1601_TO_1970;
}

/******************************************************************************
 *       RtlSecondsSince1980ToTime [NTDLL.@]
 *
 * Convert a count of seconds since 1980 to a time.
 *
 * PARAMS
 *   Seconds [I] Time to convert.
 *   Time    [O] Destination for the converted time.
 *
 * RETURNS
 *   Nothing.
 */
void WINAPI RtlSecondsSince1980ToTime( DWORD Seconds, LARGE_INTEGER *Time )
{
    Time->QuadPart = Seconds * (ULONGLONG)TICKSPERSEC + TICKS_1601_TO_1980;
}

/******************************************************************************
 *       RtlTimeToElapsedTimeFields [NTDLL.@]
 *
 * Convert a time to a count of elapsed seconds.
 *
 * PARAMS
 *   Time       [I] Time to convert.
 *   TimeFields [O] Destination for the converted time.
 *
 * RETURNS
 *   Nothing.
 */
void WINAPI RtlTimeToElapsedTimeFields( const LARGE_INTEGER *Time, PTIME_FIELDS TimeFields )
{
    LONGLONG time;
    INT rem;

    time = Time->QuadPart / TICKSPERSEC;
    TimeFields->Milliseconds = (Time->QuadPart % TICKSPERSEC) / TICKSPERMSEC;

    /* time is now in seconds */
    TimeFields->Year  = 0;
    TimeFields->Month = 0;
    TimeFields->Day   = time / SECSPERDAY;

    /* rem is now the remaining seconds in the last day */
    rem = time % SECSPERDAY;
    TimeFields->Second = rem % 60;
    rem /= 60;
    TimeFields->Minute = rem % 60;
    TimeFields->Hour = rem / 60;
}

/***********************************************************************
 *       RtlGetSystemTimePrecise [NTDLL.@]
 *
 * Get a more accurate current system time.
 *
 * RETURNS
 *   The current system time.
 */
LONGLONG WINAPI RtlGetSystemTimePrecise( void )
{
    LONGLONG ret;

    WINE_UNIX_CALL( unix_system_time_precise, &ret );
    return ret;
}

/******************************************************************************
 *  RtlQueryPerformanceCounter   [NTDLL.@]
 */
#if defined(__aarch64__) || defined(__arm64ec__)
/* iOS-Madeira ml1117: QueryPerformanceCounter in user mode, as Windows on ARM64
 * does. It used to be a full system call (EC->unix transition, syscall
 * dispatcher, mach_continuous_time) on every read, and RDR2 reads it several
 * times per job: QueryPerformanceCounter was 5-13 % of running guest samples.
 *
 * The generic timer counts at CNTFRQ in user mode. The syscall's counter is
 * mach_continuous_time in 100 ns units, which runs at the same rate but has a
 * different origin and also advances while the device sleeps, so the offset
 * between the two is measured against the syscall and re-checked about once a
 * second of counter time. The offset only ever moves forward, and only by more
 * than 1 ms (a real sleep), so it is constant while the game runs and the
 * counter stays monotonic within and across threads. */
static ULONGLONG qpc_freq, qpc_last_sync;
static LONGLONG qpc_offset;
static LONG qpc_disabled;

static inline ULONGLONG qpc_read_cntvct(void)
{
    ULONGLONG v;
    __asm__ __volatile__( "isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory" );
    return v;
}

static inline ULONGLONG qpc_to_ticks( ULONGLONG c )
{
    return (c / qpc_freq) * TICKSPERSEC + (c % qpc_freq) * TICKSPERSEC / qpc_freq;
}

/* madeira qpc-spin-relief (rev=qpc-spin-relief-1), opt-in per game:
 * env.MADEIRA_QPC_SPIN_RELIEF = N (20..2000, microseconds; unset or 0 = off, nothing changes).
 *
 * Some games wait for the next frame, or for the GPU, by reading the clock in a
 * closed loop. [xp-api-qpc] shows it as millions of reads a second on one thread
 * with every gap under 1 us: State of Decay 2 ~10.8 M/s (build 187 log, that
 * thread 0.98 core of the process's 2.46), DARK SOULS III ~19 M/s (216, 0.95 of
 * 1.42), ASTLIBRA Revision ~7.8 M/s (225, 0.27 of 0.54), Slay the Spire 2
 * ~2.7 M/s (89, 0.33 of 1.45). On Windows that costs a spare desktop core; on
 * a phone it is one of the two fast cores and part of the heat budget.
 *
 * With the switch on, a thread that has read the clock with every gap under
 * 1 us for QPC_RELIEF_RUN_US without a break sleeps N us inside the read and
 * then returns the time after the sleep, so the game sees a correct clock and
 * polls every N us instead of every ~0.1 us. The first read after real work
 * (a gap of 1 us or more) ends the run and reads are immediate again.
 * A deadline the game spins up to is overshot by at most N us plus the wake
 * latency. Reads on other threads are not touched. 64-bit ARM64EC/ARM64 ntdll
 * only (a 32-bit game's clock reads do not come through here).
 *
 * The switch is read the first time any thread reaches the run length, so a
 * process that never spins never reads it. One line when it first acts:
 *   [qpc-relief] rev=qpc-spin-relief-1 on: N us naps ... */
#define QPC_RELIEF_RUN_US 300
/* rev=qpc-spin-relief-2. State of Decay 2 on build 231 (iPhone 17 Pro) had the line above on its
 * thread 02c8 and still read the clock up to 2.5 M times a second there: one read in about a
 * hundred came 1 us or more after the one before (the loop also asks something slower now and
 * then), and each such gap ended the run and bought another 300 us of spinning.
 * Now the run is the thread's time awake since it last did something longer than
 * QPC_RELIEF_BREAK_US between two reads, and it counts as a wait while the gaps of 1 us and
 * more add up to at most 1/4 of it. A nap still comes only straight after a read that was
 * under 1 us away, and after a longer gap only once QPC_RELIEF_TIGHT such reads have followed,
 * so code that works and takes the time around each piece of work is not put to sleep.
 * env.MADEIRA_QPC_SPIN_GAPS = 0 goes back to rev 1: any gap of 1 us ends the run. */
#define QPC_RELIEF_BREAK_US 50
#define QPC_RELIEF_TIGHT    16
struct qpc_relief { DWORD tid, tight; ULONGLONG run_start, work; };
static struct qpc_relief qpc_relief_tab[256];   /* same tid hash as ios_xp_nt.qpc; a collision only restarts a run */
static LONG qpc_relief_us = -1;                 /* -1 not read yet, 0 off, else the nap in us */
static LONG qpc_relief_gaps = 0;                /* MADEIRA_QPC_SPIN_GAPS, read with the switch above; 235: off unless 1 */
static LONG qpc_relief_said, qpc_relief_naps;

static LONG qpc_relief_read_switch(void)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING( L"MADEIRA_QPC_SPIN_RELIEF" );
    WCHAR buf[8];
    UNICODE_STRING value = { 0, sizeof(buf) - sizeof(WCHAR), buf };
    LONG us = 0;
    unsigned int i, n;

    if (!RtlQueryEnvironmentVariable_U( NULL, &name, &value ))
    {
        n = value.Length / sizeof(WCHAR);
        for (i = 0; i < n && buf[i] >= '0' && buf[i] <= '9'; i++) us = us * 10 + (buf[i] - '0');
        if (i != n || !n) us = 0;               /* not a plain number: off */
        else if (us && us < 20) us = 20;
        else if (us > 2000) us = 2000;
    }
    RtlInitUnicodeString( &name, L"MADEIRA_QPC_SPIN_GAPS" );
    value.Length = 0;
    if (!RtlQueryEnvironmentVariable_U( NULL, &name, &value ) && value.Length == sizeof(WCHAR) && buf[0] == '1')
        WriteNoFence( &qpc_relief_gaps, 1 );
    InterlockedCompareExchange( &qpc_relief_us, us, -1 );
    return ReadNoFence( &qpc_relief_us );
}

/* Called with the gap d (ticks) since this thread's previous read; returns the
 * counter to report: c itself, or a later reading taken after a nap. */
static ULONGLONG qpc_relief_step( DWORD tid, ULONGLONG c, ULONGLONG d, ULONGLONG tick_us )
{
    struct qpc_relief *r = &qpc_relief_tab[(tid >> 2) & 255];
    LARGE_INTEGER nap;
    ULONGLONG after;
    LONG us;

    if (r->tid != tid || d >= tick_us * QPC_RELIEF_BREAK_US || (d >= tick_us && !ReadNoFence( &qpc_relief_gaps )))
    {
        r->tid = tid; r->run_start = c; r->work = 0; r->tight = 0;
        return c;
    }
    if (d >= tick_us) { r->work += d; r->tight = 0; return c; }
    r->tight++;
    if (c - r->run_start < tick_us * QPC_RELIEF_RUN_US) return c;
    if (r->work > (c - r->run_start) / 4) { r->run_start = c; r->work = 0; return c; }   /* busy, not waiting */
    if (r->work && r->tight < QPC_RELIEF_TIGHT) return c;
    if (c - r->run_start > tick_us * QPC_RELIEF_RUN_US * 8)   /* an old run must not hide new work */
    {
        r->run_start = c - tick_us * QPC_RELIEF_RUN_US * 4;
        r->work /= 2;
    }
    us = ReadNoFence( &qpc_relief_us );
    if (us < 0) us = qpc_relief_read_switch();
    if (us <= 0) { r->run_start = c; return c; }   /* off: look again a run later, costs one compare per read */
    if (!InterlockedExchange( &qpc_relief_said, 1 ))
        ERR( "[qpc-relief] rev=qpc-spin-relief-2 on: %d us naps for a thread that reads the clock in a closed loop "
             "(first: thread %04x after %u us of reads, slower gaps %s; MADEIRA_QPC_SPIN_RELIEF, MADEIRA_QPC_SPIN_GAPS)\n",
             (int)us, (unsigned int)tid, QPC_RELIEF_RUN_US, ReadNoFence( &qpc_relief_gaps ) ? "allowed" : "end it" );
    if (InterlockedIncrement( &qpc_relief_naps ) == 100000)
        ERR( "[qpc-relief] 100000 naps so far, latest on thread %04x\n", (unsigned int)tid );
    nap.QuadPart = -(LONGLONG)us * 10;
    NtDelayExecution( FALSE, &nap );
    after = qpc_read_cntvct();
    r->run_start += after - c;   /* time asleep is not part of the run */
    return after;
}

static BOOL qpc_tight_sync(void)
{
    static LONG mode;   /* 0 not yet, 1 off, 2 on */

    if (!mode)
    {
        UNICODE_STRING name = RTL_CONSTANT_STRING( L"MADEIRA_QPC_TIGHT_SYNC" );
        WCHAR buf[2];
        UNICODE_STRING value = { 0, sizeof(buf), buf };

        mode = (!RtlQueryEnvironmentVariable_U( NULL, &name, &value ) && value.Length == sizeof(WCHAR) && buf[0] == '0') ? 1 : 2;
    }
    return mode == 2;
}

BOOL WINAPI DECLSPEC_HOTPATCH RtlQueryPerformanceCounter( LARGE_INTEGER *counter )
{
    ULONGLONG c;

    if (qpc_disabled) goto slow;
    if (!qpc_freq)
    {
        ULONGLONG f;
        __asm__ __volatile__( "mrs %0, cntfrq_el0" : "=r"(f) );
        if (!f) { qpc_disabled = 1; goto slow; }
        qpc_freq = f;
    }
    c = qpc_read_cntvct();
    if (!qpc_last_sync || c - qpc_last_sync >= qpc_freq)
    {
        LARGE_INTEGER sys;
        ULONGLONG c0 = qpc_read_cntvct(), c1;
        LONGLONG off;
        NtQueryPerformanceCounter( &sys, NULL );
        c1 = qpc_read_cntvct();
        off = sys.QuadPart - (LONGLONG)qpc_to_ticks( c0 + (c1 - c0) / 2 );
        /* A thread that lost its core between the reads gets an offset that is too large by up to half that time, and
         * an offset never goes back: the clock then stayed ahead for good. Take only a comparison made within 200 us;
         * a missed one is made again at the next read. env.MADEIRA_QPC_TIGHT_SYNC = 0: take every one, as before. */
        if (!qpc_last_sync || c1 - c0 < qpc_freq / 5000 || !qpc_tight_sync())
        {
            if (!qpc_last_sync || off > qpc_offset + TICKSPERSEC / 1000) qpc_offset = off;
            qpc_last_sync = c1;
        }
        c = c1;
    }
    counter->QuadPart = (LONGLONG)qpc_to_ticks( c ) + qpc_offset;
    {   /* ml1131: per-thread gap between successive reads (spin loop or not?).
         * Plain stores into the calling thread's slot; a tid-hash collision only
         * blurs the histogram. Buckets: < 1, 10, 100 us, < 1 ms, >= 1 ms. */
        static ULONGLONG t1, t10, t100, t1000;
        DWORD tid = GetCurrentThreadId();
        struct ios_xp_nt_qpc *q = &ios_xp_nt.qpc[(tid >> 2) & 255];
        if (!t1) { ios_xp_nt_init(); t1 = qpc_freq / 1000000; t10 = t1 * 10; t100 = t1 * 100; t1000 = t1 * 1000; }
        if (q->tid != tid) { q->tid = tid; q->last = c; q->calls = 0; memset( q->hist, 0, sizeof(q->hist) ); }
        else
        {
            ULONGLONG d = c - q->last, c2;
            q->hist[d < t1 ? 0 : d < t10 ? 1 : d < t100 ? 2 : d < t1000 ? 3 : 4]++;
            /* qpc-spin-relief: after a nap the reported time is the time after it, and the
             * next gap is measured from there, so the run goes on while the loop does */
            if (ReadNoFence( &qpc_relief_us ) && (c2 = qpc_relief_step( tid, c, d, t1 )) != c)
            {
                c = c2;
                counter->QuadPart = (LONGLONG)qpc_to_ticks( c ) + qpc_offset;
            }
            q->last = c;
        }
        q->calls++;
    }
    return TRUE;
slow:
    NtQueryPerformanceCounter( counter, NULL );
    return TRUE;
}
#else
BOOL WINAPI DECLSPEC_HOTPATCH RtlQueryPerformanceCounter( LARGE_INTEGER *counter )
{
    NtQueryPerformanceCounter( counter, NULL );
    return TRUE;
}
#endif

/******************************************************************************
 *  RtlQueryPerformanceFrequency   [NTDLL.@]
 */
BOOL WINAPI DECLSPEC_HOTPATCH RtlQueryPerformanceFrequency( LARGE_INTEGER *frequency )
{
    frequency->QuadPart = TICKSPERSEC;
    return TRUE;
}

/* Madeira: KUSER_SHARED_DATA cannot be mapped at 0x7ffe0000 on iOS, so every read of it
 * from a 64-bit program is a fault that the unix side answers (thousands a second in a game
 * that polls the clock). kernelbase already derives GetTickCount, GetTickCount64 and
 * QueryInterruptTime from NtQueryPerformanceCounter (10 MHz, the same clock the server
 * publishes); NtGetTickCount and RtlQueryUnbiasedInterruptTime did the page read themselves.
 * Same derivation here. env MADEIRA_USD_DIRECT=0 keeps the page read. */
static BOOL madeira_usd_direct(void)
{
    static LONG state;   /* 0 unknown, 1 on, 2 off */
    LONG s = ReadNoFence( &state );

    if (!s)
    {
        UNICODE_STRING name = RTL_CONSTANT_STRING( L"MADEIRA_USD_DIRECT" );
        WCHAR buf[4];
        UNICODE_STRING value = { 0, sizeof(buf), buf };

        s = (!RtlQueryEnvironmentVariable_U( NULL, &name, &value ) && value.Length == sizeof(WCHAR) && buf[0] == '0') ? 2 : 1;
        InterlockedExchange( &state, s );
    }
    return s == 1;
}

static ULONGLONG madeira_interrupt_time(void)
{
    LARGE_INTEGER counter, freq;

    NtQueryPerformanceCounter( &counter, &freq );
    if (freq.QuadPart == 10000000 || !freq.QuadPart) return counter.QuadPart;
    return counter.QuadPart / freq.QuadPart * 10000000 +
           counter.QuadPart % freq.QuadPart * 10000000 / freq.QuadPart;
}


/******************************************************************************
 * NtGetTickCount   (NTDLL.@)
 * ZwGetTickCount   (NTDLL.@)
 */
ULONG WINAPI DECLSPEC_HOTPATCH NtGetTickCount(void)
{
    /* note: we ignore TickCountMultiplier */
    if (madeira_usd_direct()) return (ULONG)(madeira_interrupt_time() / 10000);
    return user_shared_data->TickCount.LowPart;
}

/***********************************************************************
 *      RtlQueryTimeZoneInformation [NTDLL.@]
 *
 * Get information about the current timezone.
 *
 * PARAMS
 *   tzinfo [O] Destination for the retrieved timezone info.
 *
 * RETURNS
 *   Success: STATUS_SUCCESS.
 *   Failure: An NTSTATUS error code indicating the problem.
 */
NTSTATUS WINAPI RtlQueryTimeZoneInformation(RTL_TIME_ZONE_INFORMATION *ret)
{
    return NtQuerySystemInformation( SystemCurrentTimeZoneInformation, ret, sizeof(*ret), NULL );
}

/***********************************************************************
 *      RtlQueryDynamicTimeZoneInformation [NTDLL.@]
 *
 * Get information about the current timezone.
 *
 * PARAMS
 *   tzinfo [O] Destination for the retrieved timezone info.
 *
 * RETURNS
 *   Success: STATUS_SUCCESS.
 *   Failure: An NTSTATUS error code indicating the problem.
 */
NTSTATUS WINAPI RtlQueryDynamicTimeZoneInformation(RTL_DYNAMIC_TIME_ZONE_INFORMATION *ret)
{
    return NtQuerySystemInformation( SystemDynamicTimeZoneInformation, ret, sizeof(*ret), NULL );
}

/***********************************************************************
 *       RtlSetTimeZoneInformation [NTDLL.@]
 *
 * Set the current time zone information.
 *
 * PARAMS
 *   tzinfo [I] Timezone information to set.
 *
 * RETURNS
 *   Success: STATUS_SUCCESS.
 *   Failure: An NTSTATUS error code indicating the problem.
 *
 */
NTSTATUS WINAPI RtlSetTimeZoneInformation( const RTL_TIME_ZONE_INFORMATION *tzinfo )
{
    return STATUS_PRIVILEGE_NOT_HELD;
}

/***********************************************************************
 *        RtlQueryUnbiasedInterruptTime [NTDLL.@]
 */
BOOL WINAPI RtlQueryUnbiasedInterruptTime(ULONGLONG *time)
{
    ULONG high, low;

    if (!time)
    {
        RtlSetLastWin32ErrorAndNtStatusFromNtStatus( STATUS_INVALID_PARAMETER );
        return FALSE;
    }

    if (madeira_usd_direct())
    {
        *time = madeira_interrupt_time();
        return TRUE;
    }

    do
    {
        high = user_shared_data->InterruptTime.High1Time;
        low = user_shared_data->InterruptTime.LowPart;
    }
    while (high != user_shared_data->InterruptTime.High2Time);
    /* FIXME: should probably subtract InterruptTimeBias */
    *time = (ULONGLONG)high << 32 | low;
    return TRUE;
}

/* Windows.System.DispatcherQueue for coremessaging.
 *
 * Madeira fix "dispatcher-queue" (rule 18 header in pending-prs/dispatcher-queue/README.md).
 * Wine's coremessaging made a DispatcherQueueController with no queue inside it
 * (get_DispatcherQueue = E_NOTIMPL) and had no Windows.System.DispatcherQueue class at all, so
 * DispatcherQueue.GetForCurrentThread() failed in RoGetActivationFactory. Microsoft Bubble (Xbox,
 * Unity) then ends its bootstrap with "Failed to initialize Microsoft Advertising SDK: Error
 * initializing dispatcher queue" and "Intentionally caused fatal error" (0.2.233 Xbox 1 log, Dec 23).
 *
 * The queue runs its handlers on the thread it belongs to, from a message-only window, the way
 * Windows runs them from that thread's message loop. A dedicated queue gets its own thread with a
 * message loop. Timers are not written (CreateTimer returns E_NOTIMPL); shutdown events are accepted
 * and never raised.
 *
 * Off by default: env.MADEIRA_DISPATCHER_QUEUE = 1 turns it on (per game). 0 or unset = Wine's
 * behaviour before this fix.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#include "private.h"
#include "winuser.h"

WINE_DEFAULT_DEBUG_CHANNEL(messaging);

#define WM_DQ_INVOKE (WM_APP + 0x51)
#define WM_DQ_QUIT   (WM_APP + 0x52)

static const WCHAR dq_class_name[] = L"MadeiraDispatcherQueueWindow";
static DWORD dq_tls = TLS_OUT_OF_INDEXES;
static INIT_ONCE dq_once = INIT_ONCE_STATIC_INIT;
static int dq_switch = -1;

BOOL dispatcher_queue_enabled(void)
{
    if (dq_switch < 0)
    {
        WCHAR value[8];
        DWORD len = GetEnvironmentVariableW( L"MADEIRA_DISPATCHER_QUEUE", value, ARRAY_SIZE(value) );
        dq_switch = (len && len < ARRAY_SIZE(value) && value[0] == '1');
        if (dq_switch) ERR( "[dispatcher-queue] on (env.MADEIRA_DISPATCHER_QUEUE = 1)\n" );
    }
    return dq_switch;
}

struct dispatcher_queue
{
    IDispatcherQueue IDispatcherQueue_iface;
    IDispatcherQueue2 IDispatcherQueue2_iface;
    LONG ref;
    DWORD thread_id;
    HWND hwnd;
    HANDLE thread;      /* dedicated queues only */
    LONG next_token;
};

static inline struct dispatcher_queue *impl_from_IDispatcherQueue( IDispatcherQueue *iface )
{
    return CONTAINING_RECORD( iface, struct dispatcher_queue, IDispatcherQueue_iface );
}

static LRESULT CALLBACK dq_wndproc( HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam )
{
    if (msg == WM_DQ_INVOKE)
    {
        IDispatcherQueueHandler *handler = (IDispatcherQueueHandler *)lparam;
        HRESULT hr = IDispatcherQueueHandler_Invoke( handler );
        if (FAILED(hr)) WARN( "[dispatcher-queue] handler %p returned %#lx\n", handler, hr );
        IDispatcherQueueHandler_Release( handler );
        return 0;
    }
    if (msg == WM_DQ_QUIT)
    {
        PostQuitMessage( 0 );
        return 0;
    }
    return DefWindowProcW( hwnd, msg, wparam, lparam );
}

static BOOL WINAPI dq_init_once( INIT_ONCE *once, void *param, void **context )
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = dq_wndproc;
    wc.hInstance = GetModuleHandleW( L"coremessaging.dll" );
    wc.lpszClassName = dq_class_name;
    RegisterClassW( &wc );
    dq_tls = TlsAlloc();
    return TRUE;
}

static HRESULT WINAPI dispatcher_queue_QueryInterface( IDispatcherQueue *iface, REFIID iid, void **out )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );

    TRACE( "iface %p, iid %s, out %p.\n", iface, debugstr_guid( iid ), out );

    if (IsEqualGUID( iid, &IID_IUnknown ) ||
        IsEqualGUID( iid, &IID_IInspectable ) ||
        IsEqualGUID( iid, &IID_IAgileObject ) ||
        IsEqualGUID( iid, &IID_IDispatcherQueue ))
    {
        *out = &impl->IDispatcherQueue_iface;
        IInspectable_AddRef( *out );
        return S_OK;
    }
    if (IsEqualGUID( iid, &IID_IDispatcherQueue2 ))
    {
        *out = &impl->IDispatcherQueue2_iface;
        IInspectable_AddRef( *out );
        return S_OK;
    }

    FIXME( "%s not implemented, returning E_NOINTERFACE.\n", debugstr_guid( iid ) );
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI dispatcher_queue_AddRef( IDispatcherQueue *iface )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );
    return InterlockedIncrement( &impl->ref );
}

static ULONG WINAPI dispatcher_queue_Release( IDispatcherQueue *iface )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );
    ULONG ref = InterlockedDecrement( &impl->ref );

    if (!ref)
    {
        if (impl->thread)
        {
            /* the dedicated thread destroys its own window and leaves its loop */
            PostMessageW( impl->hwnd, WM_DQ_QUIT, 0, 0 );
            if (GetCurrentThreadId() != impl->thread_id) WaitForSingleObject( impl->thread, 5000 );
            CloseHandle( impl->thread );
        }
        else if (GetCurrentThreadId() == impl->thread_id)
        {
            if (dq_tls != TLS_OUT_OF_INDEXES && TlsGetValue( dq_tls ) == impl) TlsSetValue( dq_tls, NULL );
            DestroyWindow( impl->hwnd );
        }
        /* else: a current-thread window can only be destroyed by its own thread; it stays
         * until that thread ends. */
        free( impl );
    }
    return ref;
}

static HRESULT WINAPI dispatcher_queue_GetIids( IDispatcherQueue *iface, ULONG *iid_count, IID **iids )
{
    FIXME( "iface %p, iid_count %p, iids %p stub!\n", iface, iid_count, iids );
    return E_NOTIMPL;
}

static HRESULT WINAPI dispatcher_queue_GetRuntimeClassName( IDispatcherQueue *iface, HSTRING *class_name )
{
    return WindowsCreateString( RuntimeClass_Windows_System_DispatcherQueue,
                                wcslen( RuntimeClass_Windows_System_DispatcherQueue ), class_name );
}

static HRESULT WINAPI dispatcher_queue_GetTrustLevel( IDispatcherQueue *iface, TrustLevel *trust_level )
{
    *trust_level = BaseTrust;
    return S_OK;
}

static HRESULT WINAPI dispatcher_queue_CreateTimer( IDispatcherQueue *iface, IDispatcherQueueTimer **result )
{
    FIXME( "[dispatcher-queue] iface %p, result %p: timers not written\n", iface, result );
    if (result) *result = NULL;
    return E_NOTIMPL;
}

static HRESULT WINAPI dispatcher_queue_TryEnqueueWithPriority( IDispatcherQueue *iface, DispatcherQueuePriority priority,
                                                               IDispatcherQueueHandler *callback, boolean *result )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );

    TRACE( "iface %p, priority %d, callback %p, result %p.\n", iface, priority, callback, result );

    if (!callback || !result) return E_POINTER;
    IDispatcherQueueHandler_AddRef( callback );
    if (!PostMessageW( impl->hwnd, WM_DQ_INVOKE, 0, (LPARAM)callback ))
    {
        WARN( "[dispatcher-queue] PostMessage failed, error %lu\n", GetLastError() );
        IDispatcherQueueHandler_Release( callback );
        *result = FALSE;
        return S_OK;
    }
    *result = TRUE;
    return S_OK;
}

static HRESULT WINAPI dispatcher_queue_TryEnqueue( IDispatcherQueue *iface, IDispatcherQueueHandler *callback, boolean *result )
{
    return dispatcher_queue_TryEnqueueWithPriority( iface, DispatcherQueuePriority_Normal, callback, result );
}

static HRESULT WINAPI dispatcher_queue_add_ShutdownStarting( IDispatcherQueue *iface,
        ITypedEventHandler_DispatcherQueue_DispatcherQueueShutdownStartingEventArgs *handler, EventRegistrationToken *token )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );
    FIXME( "iface %p, handler %p: accepted, never raised\n", iface, handler );
    if (!token) return E_POINTER;
    token->value = InterlockedIncrement( &impl->next_token );
    return S_OK;
}

static HRESULT WINAPI dispatcher_queue_remove_ShutdownStarting( IDispatcherQueue *iface, EventRegistrationToken token )
{
    return S_OK;
}

static HRESULT WINAPI dispatcher_queue_add_ShutdownCompleted( IDispatcherQueue *iface,
        ITypedEventHandler_DispatcherQueue_IInspectable *handler, EventRegistrationToken *token )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue( iface );
    FIXME( "iface %p, handler %p: accepted, never raised\n", iface, handler );
    if (!token) return E_POINTER;
    token->value = InterlockedIncrement( &impl->next_token );
    return S_OK;
}

static HRESULT WINAPI dispatcher_queue_remove_ShutdownCompleted( IDispatcherQueue *iface, EventRegistrationToken token )
{
    return S_OK;
}

static const struct IDispatcherQueueVtbl dispatcher_queue_vtbl =
{
    dispatcher_queue_QueryInterface,
    dispatcher_queue_AddRef,
    dispatcher_queue_Release,
    /* IInspectable methods */
    dispatcher_queue_GetIids,
    dispatcher_queue_GetRuntimeClassName,
    dispatcher_queue_GetTrustLevel,
    /* IDispatcherQueue methods */
    dispatcher_queue_CreateTimer,
    dispatcher_queue_TryEnqueue,
    dispatcher_queue_TryEnqueueWithPriority,
    dispatcher_queue_add_ShutdownStarting,
    dispatcher_queue_remove_ShutdownStarting,
    dispatcher_queue_add_ShutdownCompleted,
    dispatcher_queue_remove_ShutdownCompleted,
};

DEFINE_IINSPECTABLE( dispatcher_queue2, IDispatcherQueue2, struct dispatcher_queue, IDispatcherQueue_iface )

static HRESULT WINAPI dispatcher_queue2_get_HasThreadAccess( IDispatcherQueue2 *iface, boolean *value )
{
    struct dispatcher_queue *impl = impl_from_IDispatcherQueue2( iface );
    if (!value) return E_POINTER;
    *value = (GetCurrentThreadId() == impl->thread_id);
    return S_OK;
}

static const struct IDispatcherQueue2Vtbl dispatcher_queue2_vtbl =
{
    dispatcher_queue2_QueryInterface,
    dispatcher_queue2_AddRef,
    dispatcher_queue2_Release,
    /* IInspectable methods */
    dispatcher_queue2_GetIids,
    dispatcher_queue2_GetRuntimeClassName,
    dispatcher_queue2_GetTrustLevel,
    /* IDispatcherQueue2 methods */
    dispatcher_queue2_get_HasThreadAccess,
};

/* Makes the queue for the calling thread (window owned by it). */
static HRESULT queue_create_here( struct dispatcher_queue **out )
{
    struct dispatcher_queue *impl;

    InitOnceExecuteOnce( &dq_once, dq_init_once, NULL, NULL );
    if (!(impl = calloc( 1, sizeof(*impl) ))) return E_OUTOFMEMORY;
    impl->IDispatcherQueue_iface.lpVtbl = &dispatcher_queue_vtbl;
    impl->IDispatcherQueue2_iface.lpVtbl = &dispatcher_queue2_vtbl;
    impl->ref = 1;
    impl->thread_id = GetCurrentThreadId();
    impl->hwnd = CreateWindowExW( 0, dq_class_name, NULL, 0, 0, 0, 0, 0, HWND_MESSAGE, NULL,
                                  GetModuleHandleW( L"coremessaging.dll" ), NULL );
    if (!impl->hwnd)
    {
        DWORD err = GetLastError();
        ERR( "[dispatcher-queue] CreateWindow failed, error %lu\n", err );
        free( impl );
        return HRESULT_FROM_WIN32( err );
    }
    if (dq_tls != TLS_OUT_OF_INDEXES) TlsSetValue( dq_tls, impl );
    *out = impl;
    return S_OK;
}

struct dedicated_start
{
    HANDLE ready;
    struct dispatcher_queue *queue;
    HRESULT hr;
};

static DWORD WINAPI dedicated_thread( void *arg )
{
    struct dedicated_start *start = arg;
    struct dispatcher_queue *queue;
    HWND hwnd;
    MSG msg;

    SetThreadDescription( GetCurrentThread(), L"DispatcherQueue" );
    start->hr = queue_create_here( &start->queue );
    queue = start->queue;
    SetEvent( start->ready );   /* start is gone after this */
    if (!queue) return 0;
    hwnd = queue->hwnd;

    while (GetMessageW( &msg, NULL, 0, 0 ) > 0)
    {
        TranslateMessage( &msg );
        DispatchMessageW( &msg );
    }
    DestroyWindow( hwnd );
    return 0;
}

HRESULT dispatcher_queue_create( BOOL dedicated, IDispatcherQueue **out )
{
    struct dispatcher_queue *impl = NULL;
    HRESULT hr;

    *out = NULL;
    if (!dedicated)
    {
        if (FAILED(hr = queue_create_here( &impl ))) return hr;
    }
    else
    {
        struct dedicated_start start = {0};
        HANDLE thread;

        if (!(start.ready = CreateEventW( NULL, TRUE, FALSE, NULL ))) return HRESULT_FROM_WIN32( GetLastError() );
        if (!(thread = CreateThread( NULL, 0, dedicated_thread, &start, 0, NULL )))
        {
            hr = HRESULT_FROM_WIN32( GetLastError() );
            CloseHandle( start.ready );
            return hr;
        }
        WaitForSingleObject( start.ready, INFINITE );
        CloseHandle( start.ready );
        if (FAILED(start.hr))
        {
            WaitForSingleObject( thread, INFINITE );
            CloseHandle( thread );
            return start.hr;
        }
        impl = start.queue;
        impl->thread = thread;
    }
    ERR( "[dispatcher-queue] queue %p made for thread %04lx (%s)\n", impl, impl->thread_id,
         dedicated ? "dedicated" : "current" );
    *out = &impl->IDispatcherQueue_iface;
    return S_OK;
}

/* Windows.System.DispatcherQueue statics: GetForCurrentThread. */

struct dispatcher_queue_statics
{
    IActivationFactory IActivationFactory_iface;
    IDispatcherQueueStatics IDispatcherQueueStatics_iface;
    LONG ref;
};

static inline struct dispatcher_queue_statics *impl_from_dq_IActivationFactory( IActivationFactory *iface )
{
    return CONTAINING_RECORD( iface, struct dispatcher_queue_statics, IActivationFactory_iface );
}

static HRESULT WINAPI dq_factory_QueryInterface( IActivationFactory *iface, REFIID iid, void **out )
{
    struct dispatcher_queue_statics *impl = impl_from_dq_IActivationFactory( iface );

    if (IsEqualGUID( iid, &IID_IUnknown ) ||
        IsEqualGUID( iid, &IID_IInspectable ) ||
        IsEqualGUID( iid, &IID_IAgileObject ) ||
        IsEqualGUID( iid, &IID_IActivationFactory ))
    {
        *out = &impl->IActivationFactory_iface;
        IInspectable_AddRef( *out );
        return S_OK;
    }
    if (IsEqualGUID( iid, &IID_IDispatcherQueueStatics ))
    {
        *out = &impl->IDispatcherQueueStatics_iface;
        IInspectable_AddRef( *out );
        return S_OK;
    }

    FIXME( "%s not implemented, returning E_NOINTERFACE.\n", debugstr_guid( iid ) );
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI dq_factory_AddRef( IActivationFactory *iface )
{
    struct dispatcher_queue_statics *impl = impl_from_dq_IActivationFactory( iface );
    return InterlockedIncrement( &impl->ref );
}

static ULONG WINAPI dq_factory_Release( IActivationFactory *iface )
{
    struct dispatcher_queue_statics *impl = impl_from_dq_IActivationFactory( iface );
    return InterlockedDecrement( &impl->ref );
}

static HRESULT WINAPI dq_factory_GetIids( IActivationFactory *iface, ULONG *iid_count, IID **iids )
{
    FIXME( "iface %p, iid_count %p, iids %p stub!\n", iface, iid_count, iids );
    return E_NOTIMPL;
}

static HRESULT WINAPI dq_factory_GetRuntimeClassName( IActivationFactory *iface, HSTRING *class_name )
{
    FIXME( "iface %p, class_name %p stub!\n", iface, class_name );
    return E_NOTIMPL;
}

static HRESULT WINAPI dq_factory_GetTrustLevel( IActivationFactory *iface, TrustLevel *trust_level )
{
    FIXME( "iface %p, trust_level %p stub!\n", iface, trust_level );
    return E_NOTIMPL;
}

static HRESULT WINAPI dq_factory_ActivateInstance( IActivationFactory *iface, IInspectable **instance )
{
    FIXME( "iface %p, instance %p stub!\n", iface, instance );
    return E_NOTIMPL;
}

static const struct IActivationFactoryVtbl dq_factory_vtbl =
{
    dq_factory_QueryInterface,
    dq_factory_AddRef,
    dq_factory_Release,
    /* IInspectable methods */
    dq_factory_GetIids,
    dq_factory_GetRuntimeClassName,
    dq_factory_GetTrustLevel,
    /* IActivationFactory methods */
    dq_factory_ActivateInstance,
};

DEFINE_IINSPECTABLE( dispatcher_queue_statics, IDispatcherQueueStatics, struct dispatcher_queue_statics, IActivationFactory_iface )

static HRESULT WINAPI dispatcher_queue_statics_GetForCurrentThread( IDispatcherQueueStatics *iface, IDispatcherQueue **result )
{
    struct dispatcher_queue *queue;

    if (!result) return E_POINTER;
    InitOnceExecuteOnce( &dq_once, dq_init_once, NULL, NULL );
    queue = dq_tls != TLS_OUT_OF_INDEXES ? TlsGetValue( dq_tls ) : NULL;
    /* Windows: null when this thread has no queue (no controller made here). */
    *result = queue ? &queue->IDispatcherQueue_iface : NULL;
    if (*result) IDispatcherQueue_AddRef( *result );
    TRACE( "[dispatcher-queue] GetForCurrentThread -> %p\n", *result );
    return S_OK;
}

static const struct IDispatcherQueueStaticsVtbl dispatcher_queue_statics_vtbl =
{
    dispatcher_queue_statics_QueryInterface,
    dispatcher_queue_statics_AddRef,
    dispatcher_queue_statics_Release,
    /* IInspectable methods */
    dispatcher_queue_statics_GetIids,
    dispatcher_queue_statics_GetRuntimeClassName,
    dispatcher_queue_statics_GetTrustLevel,
    /* IDispatcherQueueStatics methods */
    dispatcher_queue_statics_GetForCurrentThread,
};

static struct dispatcher_queue_statics dispatcher_queue_statics =
{
    {&dq_factory_vtbl},
    {&dispatcher_queue_statics_vtbl},
    1,
};

IActivationFactory *dispatcher_queue_factory = &dispatcher_queue_statics.IActivationFactory_iface;

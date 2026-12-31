#[cfg(target_os = "windows")]
pub fn start_windows_session_listener(app_handle: tauri::AppHandle) {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use tauri::{Emitter, Manager};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    const PBT_APMSUSPEND: u32 = 0x0004;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
        WTS_SESSION_LOCK,
    };

    static APP_HANDLE_PTR: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();
    let _ = APP_HANDLE_PTR.set(app_handle);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let lock_reason = match msg {
            WM_WTSSESSION_CHANGE if wparam as u32 == WTS_SESSION_LOCK => Some("system_lock"),
            WM_POWERBROADCAST if wparam as u32 == PBT_APMSUSPEND => Some("suspend"),
            _ => None,
        };

        if let Some(reason) = lock_reason {
            if let Some(handle) = APP_HANDLE_PTR.get() {
                let mut locked_now = false;
                let mut lock_this_reason = false;
                if let Some(state) = handle.try_state::<crate::AppState>() {
                    if let Ok(mut guard) = state.vault.lock() {
                        let prefs = guard.preferences();
                        lock_this_reason = match reason {
                            "system_lock" => prefs.lock_on_system_lock,
                            "suspend" => prefs.lock_on_suspend,
                            _ => false,
                        };
                        if lock_this_reason && guard.is_unlocked() {
                            guard.lock();
                            locked_now = true;
                        }
                    }
                }

                // Clear any app-managed clipboard secret (only when it still matches
                // the exact value KeyManager copied) on session lock and suspend.
                crate::clear_clipboard_if_guarded(handle, None);

                if locked_now {
                    let _ = handle.emit("vault-locked", reason);
                }
                let _ = lock_this_reason;
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    std::thread::spawn(|| unsafe {
        let class_name: Vec<u16> = "KeyManagerSessionWatcher\0".encode_utf16().collect();
        let hinstance = GetModuleHandleW(null());

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut::<c_void>(),
            hCursor: null_mut::<c_void>(),
            hbrBackground: null_mut::<c_void>(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };

        RegisterClassW(&wc);

        // A hidden top-level window (rather than a message-only window) is required
        // to receive WM_POWERBROADCAST suspend notifications in addition to
        // WM_WTSSESSION_CHANGE session-lock notifications.
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            null_mut::<c_void>(),
            hinstance,
            null(),
        );

        if !hwnd.is_null() {
            // Best-effort registration; power broadcasts still work if this fails.
            let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut::<c_void>(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn start_windows_session_listener(_app_handle: tauri::AppHandle) {
    // Windows session/power broadcast notifications are Windows-specific.
}

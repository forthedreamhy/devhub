//! Native Windows integrations (Win32 single-instance mutex, Edge/Chrome app-mode window,
//! HKCU registry autostart, MessageBoxW, and Win32 system tray icon + popup menu).
//!
//! Non-Windows targets compile clean no-op / CLI fallbacks so tests and `--probe` work anywhere.

use std::path::PathBuf;

/// Returns `true` when compiled for Windows.
pub const fn is_windows() -> bool {
    cfg!(windows)
}

/// Process-wide single-instance guard (`CreateMutexW` on Windows).
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl SingleInstanceGuard {
    /// Attempt to acquire the singleton desktop client mutex.
    /// Returns `None` when another instance of `devhub-client.exe` is already running.
    pub fn acquire() -> Option<Self> {
        #[cfg(windows)]
        {
            use std::ptr::null;
            use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let name = to_wide("Local\\DevHubWindowsClientSingleton");
            // SAFETY: Valid NUL-terminated UTF-16 string pointer, null security attributes.
            let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
            if handle == 0 {
                return Some(Self { handle: 0 });
            }
            // SAFETY: Immediately queries last Win32 error on the calling thread.
            let err = unsafe { GetLastError() };
            if err == ERROR_ALREADY_EXISTS {
                // SAFETY: Valid handle returned by CreateMutexW.
                unsafe {
                    CloseHandle(handle);
                }
                return None;
            }
            Some(Self { handle })
        }
        #[cfg(not(windows))]
        {
            Some(Self {})
        }
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: Owned mutex handle created in `acquire`.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Query whether Windows per-user autostart (`HKCU\...\Run\DevHubClient`) is enabled.
pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        };

        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        let val_name = to_wide("DevHubClient");
        let mut hkey: HKEY = 0;
        // SAFETY: Valid pointers for Win32 Registry API.
        let open_res =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open_res != ERROR_SUCCESS {
            return false;
        }
        let mut data_len: u32 = 0;
        // SAFETY: Querying value presence with null data buffer and valid length out-pointer.
        let q_res = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                null(),
                null_mut(),
                null_mut(),
                &mut data_len,
            )
        };
        // SAFETY: Closing opened registry handle.
        unsafe {
            RegCloseKey(hkey);
        }
        q_res == ERROR_SUCCESS && data_len > 2
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Enable or disable Windows per-user startup registration in `HKCU\...\Run`.
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
            KEY_WRITE, REG_SZ,
        };

        let wide_cmd = if enabled {
            let exe =
                std::env::current_exe().map_err(|e| format!("获取客户端程序路径失败: {e}"))?;
            let cmd = format!("\"{}\"", exe.display());
            Some(to_wide(&cmd))
        } else {
            None
        };

        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        let val_name = to_wide("DevHubClient");
        let mut hkey: HKEY = 0;
        // SAFETY: Valid Win32 registry arguments.
        let open_res =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if open_res != ERROR_SUCCESS {
            return Err(format!(
                "打开 Windows 启动项注册表失败（错误码 {open_res}）"
            ));
        }

        let op_res = if let Some(wide_cmd) = wide_cmd {
            let byte_len = (wide_cmd.len() * std::mem::size_of::<u16>()) as u32;
            // SAFETY: `wide_cmd` is valid UTF-16 including NUL terminator; `byte_len` matches slice size.
            unsafe {
                RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_SZ,
                    wide_cmd.as_ptr().cast::<u8>(),
                    byte_len,
                )
            }
        } else {
            // SAFETY: Valid registry key and NUL-terminated value name.
            let del = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
            if del == ERROR_FILE_NOT_FOUND {
                ERROR_SUCCESS
            } else {
                del
            }
        };

        // SAFETY: Always close opened registry key handle.
        unsafe {
            RegCloseKey(hkey);
        }

        if op_res != ERROR_SUCCESS {
            return Err(format!(
                "更新 Windows 开机自启注册表失败（错误码 {op_res}）"
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Windows 开机自动启动仅在 Windows 平台生效".to_string())
    }
}

/// Find Microsoft Edge, Google Chrome, or Brave executable on Windows for frameless `--app` mode.
pub fn find_app_browser() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let root = PathBuf::from(base);
                candidates.push(root.join("Microsoft\\Edge\\Application\\msedge.exe"));
                candidates.push(root.join("Google\\Chrome\\Application\\chrome.exe"));
                candidates.push(root.join("BraveSoftware\\Brave-Browser\\Application\\brave.exe"));
            }
        }
        candidates.into_iter().find(|p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Open DevHub in a dedicated frameless desktop app window (Edge/Chrome `--app=...`),
/// falling back to the Windows default shell browser via `ShellExecuteW`.
pub fn launch_app_window(url: &str, width: u32, height: u32) -> Result<String, String> {
    #[cfg(windows)]
    {
        use crate::config::ClientConfig;
        use std::process::{Command, Stdio};

        let profile_dir = ClientConfig::browser_profile_dir();
        let _ = std::fs::create_dir_all(&profile_dir);

        if let Some(browser) = find_app_browser() {
            let mut cmd = Command::new(&browser);
            cmd.arg(format!("--app={url}"))
                .arg(format!("--user-data-dir={}", profile_dir.display()))
                .arg(format!(
                    "--window-size={},{}",
                    width.max(900),
                    height.max(600)
                ))
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| format!("启动桌面窗口 {} 失败: {e}", browser.display()))?;
            return Ok(browser.display().to_string());
        }

        // Fallback to system default browser via ShellExecuteW
        use std::ptr::null;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op = to_wide("open");
        let target = to_wide(url);
        // SAFETY: Valid NUL-terminated UTF-16 pointers.
        let rc = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if rc <= 32 {
            return Err(format!("打开系统浏览器失败（返回码 {rc}）"));
        }
        Ok("default-browser".to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = (url, width, height);
        Ok("headless".to_string())
    }
}

/// Display a native error message box on Windows (or print to stderr on other OSes).
pub fn show_error_box(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let wide_title = to_wide(title);
        let wide_msg = to_wide(message);
        // SAFETY: Valid NUL-terminated UTF-16 strings.
        unsafe {
            MessageBoxW(
                0,
                wide_msg.as_ptr(),
                wide_title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("[{title}] {message}");
    }
}

/// Run the native Win32 system tray icon message loop on the main thread until the user quits.
#[cfg(windows)]
pub fn run_tray_loop(
    base_url: String,
    window_width: u32,
    window_height: u32,
    on_quit: Box<dyn FnOnce() + Send>,
) -> Result<(), String> {
    use std::mem::{size_of, zeroed};
    use std::ptr::null;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassW,
        SetForegroundWindow, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, IDI_APPLICATION,
        MF_CHECKED, MF_SEPARATOR, MF_STRING, MSG, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
        WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const TRAY_UID: u32 = 1;
    const CMD_OPEN_APP: i32 = 1001;
    const CMD_OPEN_SETTINGS: i32 = 1002;
    const CMD_TOGGLE_AUTOSTART: i32 = 1003;
    const CMD_QUIT: i32 = 1004;

    struct TrayCtx {
        base_url: String,
        width: u32,
        height: u32,
    }
    static TRAY_CTX: OnceLock<TrayCtx> = OnceLock::new();
    let _ = TRAY_CTX.set(TrayCtx {
        base_url,
        width: window_width,
        height: window_height,
    });

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON => {
                let event = (lparam & 0xFFFF) as u32;
                if event == WM_LBUTTONDBLCLK {
                    if let Some(ctx) = TRAY_CTX.get() {
                        let url = format!("{}/", ctx.base_url);
                        let _ = launch_app_window(&url, ctx.width, ctx.height);
                    }
                    return 0;
                }
                if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                    let menu = CreatePopupMenu();
                    if menu != 0 {
                        let open_lbl = to_wide("打开 DevHub 工作台");
                        let cfg_lbl = to_wide("切换服务器 / 证书设置");
                        let auto_lbl = to_wide("开机自动启动");
                        let quit_lbl = to_wide("退出 DevHub 客户端");

                        AppendMenuW(menu, MF_STRING, CMD_OPEN_APP as usize, open_lbl.as_ptr());
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_OPEN_SETTINGS as usize,
                            cfg_lbl.as_ptr(),
                        );
                        AppendMenuW(menu, MF_SEPARATOR, 0, null());
                        let auto_flags = if is_autostart_enabled() {
                            MF_STRING | MF_CHECKED
                        } else {
                            MF_STRING
                        };
                        AppendMenuW(
                            menu,
                            auto_flags,
                            CMD_TOGGLE_AUTOSTART as usize,
                            auto_lbl.as_ptr(),
                        );
                        AppendMenuW(menu, MF_SEPARATOR, 0, null());
                        AppendMenuW(menu, MF_STRING, CMD_QUIT as usize, quit_lbl.as_ptr());

                        let mut pt = POINT { x: 0, y: 0 };
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        let selected = TrackPopupMenu(
                            menu,
                            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            null(),
                        );
                        DestroyMenu(menu);

                        match selected {
                            CMD_OPEN_APP => {
                                if let Some(ctx) = TRAY_CTX.get() {
                                    let url = format!("{}/", ctx.base_url);
                                    let _ = launch_app_window(&url, ctx.width, ctx.height);
                                }
                            }
                            CMD_OPEN_SETTINGS => {
                                if let Some(ctx) = TRAY_CTX.get() {
                                    let url = format!("{}/__client/", ctx.base_url);
                                    let _ = launch_app_window(&url, ctx.width, ctx.height);
                                }
                            }
                            CMD_TOGGLE_AUTOSTART => {
                                let next = !is_autostart_enabled();
                                if let Err(e) = set_autostart(next) {
                                    show_error_box("DevHub 桌面客户端", &e);
                                }
                            }
                            CMD_QUIT => {
                                DestroyWindow(hwnd);
                            }
                            _ => {}
                        }
                    }
                    return 0;
                }
                0
            }
            WM_DESTROY => {
                let mut nid: NOTIFYICONDATAW = zeroed();
                nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = TRAY_UID;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    // SAFETY: Standard Win32 hidden window + Shell_NotifyIconW message loop.
    unsafe {
        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide("DevHubClientTrayClass");
        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinstance;
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let title = to_wide("DevHub Desktop Client");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            0,
            0,
            hinstance,
            null(),
        );
        if hwnd == 0 {
            return Err("创建 Windows 系统托盘窗口失败".to_string());
        }

        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = LoadIconW(0, IDI_APPLICATION);
        let tip = to_wide("DevHub 桌面客户端（双击打开，右键切换服务器）");
        let copy_len = tip.len().min(nid.szTip.len().saturating_sub(1));
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
        Shell_NotifyIconW(NIM_ADD, &nid);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    on_quit();
    Ok(())
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

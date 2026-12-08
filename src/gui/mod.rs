//! 单窗口、状态优先的 Win11 原生质感 GUI。逻辑全部在 Rust 内完成，不再依赖 PowerShell。

mod layout;
mod render;
mod theme;

use std::ffi::c_void;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HGLOBAL, HINSTANCE, HMODULE, HWND,
    LPARAM, LRESULT, RECT, WPARAM,
};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, InvalidateRect, UpdateWindow, PAINTSTRUCT,
};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi,
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_DOWN, VK_END,
    VK_ESCAPE, VK_HOME, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_TAB, VK_UP, VK_V,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, FindWindowW, GetClientRect, GetMessageW,
    GetWindowLongPtrW, KillTimer, LoadCursorW, LoadImageW, MessageBoxW, PostMessageW,
    PostQuitMessage, RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, SystemParametersInfoW, TranslateMessage,
    CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, HICON, HTCLIENT, ICON_BIG, ICON_SMALL,
    IDC_ARROW, IDC_HAND, IMAGE_ICON, LR_SHARED, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MSG,
    SM_CXICON, SM_CXSMICON, SPI_GETWORKAREA, SWP_NOSIZE, SWP_NOZORDER, SW_RESTORE, SW_SHOWNORMAL,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WM_APP, WM_CHAR, WM_CLOSE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_PAINT, WM_SETCURSOR, WM_SETICON, WM_SETTINGCHANGE, WM_SIZE, WM_THEMECHANGED,
    WM_TIMER, WNDCLASSW, WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW,
};

use crate::check::{self, CheckState, Unsupported};
use crate::host::{HostProfile, Verdict};
use crate::plan::Plan;
use crate::win;
use crate::win::env::{self, PrepReport};
use crate::win::install;
use crate::win::sys;
use crate::win::task;

use theme::{Color, Theme};

const WM_APP_DONE: u32 = WM_APP + 1;
const TIMER_SPIN: usize = 1;
const TIMER_TOAST: usize = 2;
const DISCLAIMER: &str = include_str!("../../DISCLAIMER.md");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Click {
    Enable,
    Check,
    Details,
    Prepare,
    Cleanup,
    Uninstall,
    Log,
    Disclaimer,
    ModalPrimary,
    ModalSecondary,
    FieldName,
    FieldPassword,
    FieldConfirm,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Field {
    Name,
    Password,
    Confirm,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ModalKind {
    Message,
    Confirm,
    Consent,
    Account,
    Details,
    Log,
}

pub(crate) enum Modal {
    Message {
        title: String,
        body: String,
        error: bool,
        scroll: f32,
    },
    Consent {
        pending: Pending,
        scroll: f32,
    },
    Confirm {
        title: String,
        body: String,
        danger: bool,
        pending: Pending,
        scroll: f32,
    },
    Account {
        name: String,
        password: String,
        confirm: String,
        focus: Field,
        error: Option<String>,
        existing: bool,
        /// 账户已存在且注释标记为本工具创建，允许通过输入新密码重置。
        ours: bool,
    },
    Details {
        title: String,
        text: String,
        scroll: f32,
        error: bool,
    },
    Log {
        scroll: f32,
    },
}

impl Modal {
    fn kind(&self) -> ModalKind {
        match self {
            Modal::Message { .. } => ModalKind::Message,
            Modal::Consent { .. } => ModalKind::Consent,
            Modal::Confirm { .. } => ModalKind::Confirm,
            Modal::Account { .. } => ModalKind::Account,
            Modal::Details { .. } => ModalKind::Details,
            Modal::Log { .. } => ModalKind::Log,
        }
    }
}

#[derive(Clone)]
pub(crate) enum Pending {
    Enable,
    Prepare { name: String, password: String },
    Cleanup,
    Uninstall,
}

enum Job {
    Refresh,
    Check,
    Enable,
    Prepare { name: String, password: String },
    Cleanup,
    Uninstall,
}

struct Done {
    result: Result<String, String>,
    status: Option<Status>,
}

enum Event {
    Progress(String),
    Done(Box<Done>),
}

struct Busy {
    label: String,
    step: String,
}

struct Toast {
    text: String,
    error: bool,
    until: Instant,
}

#[derive(Default, Clone)]
pub(crate) struct Status {
    pub os_line: String,
    pub verdict: String,
    pub capable: bool,
    pub module: String,
    pub module_pending: bool,
    pub patch_pending: bool,
    pub service: String,
    pub patch: String,
    pub patch_ok: bool,
    pub install: String,
    pub task: String,
    pub account: String,
    pub targets: String,
    pub ready: bool,
}

impl Status {
    fn pill(&self, theme: &Theme) -> (String, Color) {
        if !self.ready {
            ("检测中".into(), theme.muted)
        } else if !self.capable {
            ("不可用".into(), theme.danger)
        } else if self.patch_ok {
            ("已启用".into(), theme.success)
        } else if self.module_pending {
            ("待启用".into(), theme.warning)
        } else {
            ("待应用".into(), theme.warning)
        }
    }
}

pub(crate) struct App {
    hwnd: HWND,
    theme: Theme,
    dpi: f32,
    pixel_w: i32,
    pixel_h: i32,
    renderer: Option<render::Renderer>,
    status: Status,
    busy: Option<Busy>,
    modal: Option<Modal>,
    toast: Option<Toast>,
    log: Vec<String>,
    hover: Option<Click>,
    pressed: Option<Click>,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    preview: bool,
    consent_seen: bool,
    hand: windows::Win32::UI::WindowsAndMessaging::HCURSOR,
    spin: u32,
    last_mouse: (f32, f32),
    /// 客户区低于 440 DIP 时主内容整体上移的像素。
    main_scroll: f32,
    /// 用户正在查看其它弹窗时到达的操作结果，等弹窗关闭后再展示。
    pending_result: Option<(String, String, bool)>,
}

pub fn run() -> std::process::ExitCode {
    let preview = preview_mode();
    if !preview && !win::is_elevated() {
        if relaunch_elevated() {
            return std::process::ExitCode::SUCCESS;
        }
        unsafe {
            MessageBoxW(
                None,
                w!("rdpmulti 需要管理员权限才能配置远程桌面。请在 UAC 提示中选择“是”。"),
                w!("rdpmulti"),
                MB_OK | MB_ICONERROR,
            );
        }
        return std::process::ExitCode::from(1);
    }

    // 提权后的 GUI 只允许一个实例；否则两个实例会并发改写状态、账户与安装文件。
    let _instance = if preview {
        None
    } else {
        match acquire_instance() {
            Instance::Acquired(guard) => Some(guard),
            Instance::Running => {
                focus_existing();
                return std::process::ExitCode::SUCCESS;
            }
            Instance::Unavailable => None,
        }
    };

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }
    let code = run_window(preview);
    unsafe { CoUninitialize() };
    std::process::ExitCode::from(code as u8)
}

struct InstanceGuard(HANDLE);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

enum Instance {
    Acquired(InstanceGuard),
    Running,
    Unavailable,
}

fn acquire_instance() -> Instance {
    unsafe {
        let try_create = |name: windows::core::PCWSTR| -> Option<(HANDLE, bool)> {
            match CreateMutexW(None, true, name) {
                Ok(handle) => {
                    let exists = GetLastError() == ERROR_ALREADY_EXISTS;
                    if exists {
                        let _ = CloseHandle(handle);
                    }
                    Some((handle, exists))
                }
                Err(_) => None,
            }
        };
        // Global 命名空间可跨会话；若权限不足再退回当前会话，至少阻止同桌面双开。
        match try_create(w!("Global\\rdpmulti.gui"))
            .or_else(|| try_create(w!("Local\\rdpmulti.gui")))
        {
            Some((handle, false)) => Instance::Acquired(InstanceGuard(handle)),
            Some((_, true)) => Instance::Running,
            None => Instance::Unavailable,
        }
    }
}

fn focus_existing() {
    unsafe {
        if let Ok(hwnd) = FindWindowW(w!("rdpmulti.gui"), PCWSTR::null()) {
            if !hwnd.0.is_null() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
                return;
            }
        }
        MessageBoxW(
            None,
            w!("rdpmulti 已在运行。请切换到已打开的窗口。"),
            w!("rdpmulti"),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn preview_mode() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var_os("RDPMULTI_GUI_PREVIEW").is_some()
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

fn relaunch_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let r = ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            w!("--gui"),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        r.0 as isize > 32
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 按 Windows 的 UTF-16 单元上限追加文本，避免代理对把长度算少。
fn append_utf16_limited(dst: &mut String, text: &str, max: usize) {
    let mut used = dst.encode_utf16().count();
    for c in text.chars() {
        let width = c.len_utf16();
        if used + width > max {
            break;
        }
        dst.push(c);
        used += width;
    }
}

/// 载入 exe 内嵌的应用图标（资源 ID 1）。资源缺失时返回空句柄，退回系统默认图标。
fn app_icon(module: HMODULE, dpi: u32, small: bool) -> HICON {
    unsafe {
        let metric = if small { SM_CXSMICON } else { SM_CXICON };
        let size = GetSystemMetricsForDpi(metric, dpi).max(1);
        match LoadImageW(
            Some(HINSTANCE(module.0)),
            PCWSTR(1 as *const u16),
            IMAGE_ICON,
            size,
            size,
            LR_SHARED,
        ) {
            Ok(handle) => HICON(handle.0),
            Err(_) => HICON::default(),
        }
    }
}

fn run_window(preview: bool) -> i32 {
    unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let dpi = GetDpiForSystem();
        let class_w = wide("rdpmulti.gui");
        let cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: HINSTANCE(hinst.0),
            hIcon: app_icon(hinst, dpi, false),
            hCursor: cursor,
            hbrBackground: Default::default(),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: PCWSTR(class_w.as_ptr()),
        };
        let _ = RegisterClassW(&wc);

        let scale = dpi as f32 / 96.0;
        let mut work = RECT::default();
        let _ = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut work as *mut RECT as *mut c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        let work_w = (work.right - work.left).max(1) as f32;
        let work_h = (work.bottom - work.top).max(1) as f32;

        let mut rect = RECT {
            left: 0,
            top: 0,
            right: (960.0 * scale) as i32,
            bottom: (790.0 * scale) as i32,
        };
        let _ =
            AdjustWindowRectExForDpi(&mut rect, WS_OVERLAPPEDWINDOW, false, WS_EX_APPWINDOW, dpi);
        let win_w = ((rect.right - rect.left) as f32)
            .min(work_w)
            .max(560.0_f32.min(work_w));
        let win_h = ((rect.bottom - rect.top) as f32)
            .min(work_h)
            .max(400.0_f32.min(work_h));

        let hwnd = match CreateWindowExW(
            WS_EX_APPWINDOW,
            PCWSTR(class_w.as_ptr()),
            w!("rdpmulti"),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            win_w as i32,
            win_h as i32,
            None,
            None,
            Some(HINSTANCE(hinst.0)),
            None,
        ) {
            Ok(h) => h,
            Err(_) => return 1,
        };
        // 标题栏与任务栏分别使用对应尺寸的图标，避免系统把大图缩放出模糊边缘。
        let icon_big = app_icon(hinst, dpi, false);
        if !icon_big.0.is_null() {
            SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_BIG as usize)),
                Some(LPARAM(icon_big.0 as isize)),
            );
        }
        let icon_small = app_icon(hinst, dpi, true);
        if !icon_small.0.is_null() {
            SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_SMALL as usize)),
                Some(LPARAM(icon_small.0 as isize)),
            );
        }
        let _ = SetWindowPos(
            hwnd,
            None,
            work.left + ((work_w - win_w) / 2.0) as i32,
            work.top + ((work_h - win_h) / 2.0) as i32,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER,
        );

        let theme = Theme::from_system();
        let dark: i32 = if theme.dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const i32 as *const c_void,
            4,
        );
        let corner = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner as *const _ as *const c_void,
            4,
        );

        let mut app = Box::new(App::new(hwnd, preview, theme));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &mut *app as *mut App as isize);
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = UpdateWindow(hwnd);
        app.spawn(Job::Refresh);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        msg.wParam.0 as i32
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_DESTROY => {
            let _ = KillTimer(Some(hwnd), TIMER_SPIN);
            let _ = KillTimer(Some(hwnd), TIMER_TOAST);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_CLOSE => {
            // 先结束对 App 的借用，再让系统销毁窗口，避免嵌套消息重入时出现第二个 &mut App。
            let busy = (*ptr).busy.is_some();
            if !busy {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            (*ptr).show_message("操作进行中", "请等待当前操作完成后再关闭窗口。", false);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let rect = *(lparam.0 as *const RECT);
            let _ = SetWindowPos(
                hwnd,
                None,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                SWP_NOZORDER,
            );
            (*ptr).on_dpi();
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let dpi = GetDpiForWindow(hwnd) as f32 / 96.0;
            let mut monitor = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let work = if unsafe {
                GetMonitorInfoW(
                    MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST),
                    &mut monitor,
                )
            }
            .as_bool()
            {
                monitor.rcWork
            } else {
                let mut work = RECT::default();
                let _ = SystemParametersInfoW(
                    SPI_GETWORKAREA,
                    0,
                    Some(&mut work as *mut RECT as *mut c_void),
                    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
                );
                work
            };
            let work_w = work.right - work.left;
            let work_h = work.bottom - work.top;
            let min_w = (560.0 * dpi) as i32;
            let min_h = (400.0 * dpi) as i32;
            let mm = &mut *(lparam.0 as *mut windows::Win32::UI::WindowsAndMessaging::MINMAXINFO);
            // 最小尺寸不能把窗口顶出当前显示器的工作区。
            mm.ptMinTrackSize.x = if work_w > 0 { min_w.min(work_w) } else { min_w };
            mm.ptMinTrackSize.y = if work_h > 0 { min_h.min(work_h) } else { min_h };
            LRESULT(0)
        }
        WM_PAINT => {
            (*ptr).paint();
            LRESULT(0)
        }
        WM_SIZE => {
            (*ptr).on_size();
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            (*ptr).on_mouse_move(lparam);
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            (*ptr).on_press(lparam, true);
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            (*ptr).on_press(lparam, false);
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            (*ptr).on_wheel(wparam);
            LRESULT(0)
        }
        WM_CHAR => {
            (*ptr).on_char(wparam.0 as u32);
            LRESULT(0)
        }
        WM_KEYDOWN => {
            (*ptr).on_key(wparam.0 as u32);
            LRESULT(0)
        }
        WM_TIMER => {
            (*ptr).on_timer(wparam.0);
            LRESULT(0)
        }
        WM_SETCURSOR => {
            if (lparam.0 & 0xFFFF) as u32 == HTCLIENT {
                let (hit, hand) = {
                    let app = &*ptr;
                    (app.hit_at(app.last_mouse.0, app.last_mouse.1), app.hand)
                };
                if hit.is_some() {
                    SetCursor(Some(hand));
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            (*ptr).refresh_theme();
            LRESULT(0)
        }
        WM_APP_DONE => {
            (*ptr).drain_events();
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

impl App {
    fn refresh_theme(&mut self) {
        self.theme = Theme::from_system();
        let dark: i32 = if self.theme.dark { 1 } else { 0 };
        unsafe {
            let _ = DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark as *const i32 as *const c_void,
                4,
            );
        }
        self.repaint();
    }

    fn new(hwnd: HWND, preview: bool, theme: Theme) -> Self {
        let (tx, rx) = channel();
        let hand = unsafe { LoadCursorW(None, IDC_HAND).unwrap_or_default() };
        let mut app = Self {
            hwnd,
            theme,
            dpi: 1.0,
            pixel_w: 0,
            pixel_h: 0,
            renderer: None,
            status: Status::default(),
            busy: None,
            modal: None,
            toast: None,
            log: Vec::new(),
            hover: None,
            pressed: None,
            tx,
            rx,
            preview,
            consent_seen: false,
            hand,
            spin: 0,
            last_mouse: (0.0, 0.0),
            main_scroll: 0.0,
            pending_result: None,
        };
        app.on_size();
        app
    }

    fn on_size(&mut self) {
        unsafe {
            let mut r = RECT::default();
            if GetClientRect(self.hwnd, &mut r).is_ok() {
                self.pixel_w = r.right - r.left;
                self.pixel_h = r.bottom - r.top;
            }
            self.dpi = GetDpiForWindow(self.hwnd) as f32 / 96.0;
        }
        if let Some(r) = self.renderer.as_mut() {
            r.invalidate_size();
        }
        // 窗口/DPI 变化会改变视口高度，滚动量必须按新视口重新夹紧。
        self.scroll_modal(0.0);
        self.main_scroll = self.main_scroll.clamp(0.0, self.main_scroll_max());
        self.repaint();
    }

    fn on_dpi(&mut self) {
        self.dpi = unsafe { GetDpiForWindow(self.hwnd) as f32 / 96.0 };
        self.on_size();
        self.renderer = None;
        self.repaint();
    }

    fn repaint(&self) {
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    fn paint(&mut self) {
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let _hdc = BeginPaint(self.hwnd, &mut ps);
            let mut r = self.renderer.take().unwrap_or_else(render::Renderer::new);
            r.draw(self);
            self.renderer = Some(r);
            let _ = EndPaint(self.hwnd, &ps);
        }
    }

    fn logical(&self, lparam: LPARAM) -> (f32, f32) {
        let x = (lparam.0 & 0xFFFF) as i16 as f32 / self.dpi.max(0.5);
        let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32 / self.dpi.max(0.5);
        (x, y)
    }

    fn on_mouse_move(&mut self, lparam: LPARAM) {
        let (x, y) = self.logical(lparam);
        self.last_mouse = (x, y);
        let hit = self.hit_at(x, y);
        if hit != self.hover {
            self.hover = hit;
            self.repaint();
        }
    }

    fn on_press(&mut self, lparam: LPARAM, down: bool) {
        let (x, y) = self.logical(lparam);
        let hit = self.hit_at(x, y);
        if down {
            unsafe {
                SetCapture(self.hwnd);
            }
            self.pressed = hit;
            if let (
                Some(Modal::Account {
                    focus,
                    existing,
                    ours,
                    ..
                }),
                Some(h),
            ) = (self.modal.as_mut(), hit)
            {
                match h {
                    Click::FieldName => *focus = Field::Name,
                    Click::FieldPassword | Click::FieldConfirm if *existing && !*ours => {
                        *focus = Field::Name
                    }
                    Click::FieldPassword => *focus = Field::Password,
                    Click::FieldConfirm => *focus = Field::Confirm,
                    _ => {}
                }
            }
            self.repaint();
        } else {
            unsafe {
                let _ = ReleaseCapture();
            }
            let pressed = self.pressed.take();
            if pressed.is_some() && pressed == hit {
                self.activate(hit.unwrap());
            }
            self.repaint();
        }
    }

    fn on_wheel(&mut self, wparam: WPARAM) {
        let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as f32 / 120.0;
        if self.modal.is_some() {
            self.scroll_modal(-delta * 48.0);
        } else {
            self.scroll_main(-delta * 48.0);
        }
    }

    fn main_scroll_max(&self) -> f32 {
        let w = self.pixel_w as f32 / self.dpi.max(0.5);
        let h = self.pixel_h as f32 / self.dpi.max(0.5);
        layout::main(w, h).content_scroll_max()
    }

    fn scroll_main(&mut self, delta: f32) {
        let max = self.main_scroll_max();
        let next = (self.main_scroll + delta).clamp(0.0, max);
        if (next - self.main_scroll).abs() > f32::EPSILON {
            self.main_scroll = next;
            self.repaint();
        }
    }

    fn user_modal_open(&self) -> bool {
        matches!(
            self.modal,
            Some(
                Modal::Details { .. }
                    | Modal::Log { .. }
                    | Modal::Consent { .. }
                    | Modal::Confirm { .. }
                    | Modal::Account { .. }
            )
        )
    }

    fn show_result(&mut self, title: &str, text: String, error: bool) {
        let long = text.contains('\n') || text.chars().count() > 35;
        if error {
            if long {
                self.modal = Some(Modal::Details {
                    title: title.into(),
                    text,
                    scroll: 0.0,
                    error: true,
                });
            } else {
                self.show_message(title, &text, true);
            }
        } else if long {
            // 多行结果（尤其是连接地址）用可滚动的详情弹窗，避免卡片裁切。
            self.modal = Some(Modal::Details {
                title: title.into(),
                text,
                scroll: 0.0,
                error: false,
            });
        } else {
            self.toast(text, false);
        }
    }

    fn present_result(&mut self, title: &str, text: String, error: bool) {
        if self.user_modal_open() {
            // 不打断用户正在看的详情/记录/确认；关闭后再展示完整结果。
            self.pending_result = Some((title.into(), text, error));
        } else {
            self.pending_result = None;
            self.show_result(title, text, error);
        }
    }

    fn flush_pending_result(&mut self) {
        if self.user_modal_open() {
            return;
        }
        if let Some((title, text, error)) = self.pending_result.take() {
            self.show_result(&title, text, error);
        }
    }

    fn modal_layout(&self, kind: ModalKind) -> layout::ModalLayout {
        let dpi = self.dpi.max(0.5);
        layout::modal(kind, self.pixel_w as f32 / dpi, self.pixel_h as f32 / dpi)
    }

    /// 把可滚动弹窗的内容移动 delta 像素（正值向上），夹紧到内容末尾而不是滚出空白。
    fn scroll_modal(&mut self, delta: f32) {
        let Some(kind) = self.modal.as_ref().map(Modal::kind) else {
            return;
        };
        if !matches!(
            kind,
            ModalKind::Consent
                | ModalKind::Details
                | ModalKind::Log
                | ModalKind::Message
                | ModalKind::Confirm
        ) {
            return;
        }
        let l = self.modal_layout(kind);
        let log_text;
        let text: &str = match self.modal.as_ref() {
            Some(Modal::Consent { .. }) => DISCLAIMER,
            Some(Modal::Details { text, .. }) => text,
            Some(Modal::Message { body, .. }) => body,
            Some(Modal::Confirm { body, .. }) => body,
            Some(Modal::Log { .. }) => {
                log_text = if self.log.is_empty() {
                    "本次运行还没有操作记录。".to_string()
                } else {
                    self.log.join("\n")
                };
                &log_text
            }
            _ => return,
        };
        let max = self
            .renderer
            .as_ref()
            .map(|r| r.scroll_max(text, l.body.w, l.body.h))
            .unwrap_or(0.0);
        if let Some(
            Modal::Consent { scroll, .. }
            | Modal::Details { scroll, .. }
            | Modal::Message { scroll, .. }
            | Modal::Confirm { scroll, .. }
            | Modal::Log { scroll },
        ) = self.modal.as_mut()
        {
            *scroll = (*scroll + delta).clamp(0.0, max);
        }
        self.repaint();
    }

    fn on_char(&mut self, ch: u32) {
        if ch < 0x20 || ch == 0x7F {
            return;
        }
        let Some(c) = char::from_u32(ch) else {
            return;
        };
        let Some(Modal::Account {
            name,
            password,
            confirm,
            focus,
            error,
            existing,
            ours,
            ..
        }) = self.modal.as_mut()
        else {
            return;
        };
        if *existing && !*ours && matches!(focus, Field::Password | Field::Confirm) {
            return;
        }
        *error = None;
        match focus {
            Field::Name if name.encode_utf16().count() + c.len_utf16() <= 20 => name.push(c),
            Field::Password if password.encode_utf16().count() + c.len_utf16() <= 128 => {
                password.push(c)
            }
            Field::Confirm if confirm.encode_utf16().count() + c.len_utf16() <= 128 => {
                confirm.push(c)
            }
            _ => {}
        }
        self.update_existing();
        self.repaint();
    }

    fn on_key(&mut self, vk: u32) {
        if self.modal.is_none() {
            // 主界面没有弹窗时也要支持键盘滚动，否则小窗口下键盘用户到不了底部。
            let page = (self.pixel_h as f32 / self.dpi.max(0.5)) * 0.8;
            let delta = match VIRTUAL_KEY(vk as u16) {
                VK_PRIOR => -page,
                VK_NEXT => page,
                VK_HOME => -1.0e9,
                VK_END => 1.0e9,
                VK_UP => -48.0,
                VK_DOWN => 48.0,
                _ => return,
            };
            self.scroll_main(delta);
            return;
        }
        if VIRTUAL_KEY(vk as u16) == VK_V
            && unsafe { GetKeyState(VK_CONTROL.0 as i32) } < 0
            && unsafe { GetKeyState(VK_MENU.0 as i32) } >= 0
        {
            self.paste_clipboard();
            return;
        }
        match VIRTUAL_KEY(vk as u16) {
            VK_ESCAPE => {
                self.modal = None;
                self.flush_pending_result();
                self.repaint();
            }
            VK_BACK => {
                if let Some(Modal::Account {
                    name,
                    password,
                    confirm,
                    focus,
                    error,
                    existing,
                    ours,
                    ..
                }) = self.modal.as_mut()
                {
                    *error = None;
                    if *existing && !*ours && matches!(focus, Field::Password | Field::Confirm) {
                        return;
                    }
                    match focus {
                        Field::Name => {
                            name.pop();
                        }
                        Field::Password => {
                            password.pop();
                        }
                        Field::Confirm => {
                            confirm.pop();
                        }
                    }
                }
                self.update_existing();
                self.repaint();
            }
            VK_TAB => {
                if let Some(Modal::Account {
                    focus,
                    existing,
                    ours,
                    ..
                }) = self.modal.as_mut()
                {
                    if *existing && !*ours {
                        *focus = Field::Name;
                    } else {
                        *focus = match *focus {
                            Field::Name => Field::Password,
                            Field::Password => Field::Confirm,
                            Field::Confirm => Field::Name,
                        };
                    }
                }
                self.repaint();
            }
            VK_RETURN => match self.modal {
                // 危险确认不把回车当“执行”；默认取消，避免连续回车误操作。
                Some(Modal::Confirm { .. }) | Some(Modal::Consent { .. }) => {
                    self.modal = None;
                    self.flush_pending_result();
                    self.repaint();
                }
                _ => self.activate(Click::ModalPrimary),
            },
            VK_PRIOR | VK_NEXT | VK_HOME | VK_END | VK_UP | VK_DOWN => {
                let page = (self.pixel_h as f32 / self.dpi.max(0.5)) * 0.8;
                let delta = match VIRTUAL_KEY(vk as u16) {
                    VK_PRIOR => -page,
                    VK_NEXT => page,
                    VK_HOME => -1.0e9,
                    VK_END => 1.0e9,
                    VK_UP => -48.0,
                    _ => 48.0,
                };
                if self.modal.is_some() {
                    self.scroll_modal(delta);
                } else {
                    self.scroll_main(delta);
                }
            }
            _ => {}
        }
    }

    fn paste_clipboard(&mut self) {
        let Some(Modal::Account { .. }) = self.modal.as_ref() else {
            return;
        };
        let text = unsafe {
            if OpenClipboard(Some(self.hwnd)).is_err() {
                return;
            }
            let mut text = String::new();
            if IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32).is_ok() {
                if let Ok(handle) = GetClipboardData(CF_UNICODETEXT.0 as u32) {
                    let ptr = GlobalLock(HGLOBAL(handle.0)) as *const u16;
                    if !ptr.is_null() {
                        let cap = GlobalSize(HGLOBAL(handle.0)) / 2;
                        let mut len = 0usize;
                        while len < cap && *ptr.add(len) != 0 {
                            len += 1;
                        }
                        text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                        let _ = GlobalUnlock(HGLOBAL(handle.0));
                    }
                }
            }
            let _ = CloseClipboard();
            text
        };
        let text: String = text.chars().filter(|c| !c.is_control()).collect();
        if text.is_empty() {
            return;
        }
        let Some(Modal::Account {
            name,
            password,
            confirm,
            focus,
            error,
            existing,
            ours,
            ..
        }) = self.modal.as_mut()
        else {
            return;
        };
        if *existing && !*ours && matches!(focus, Field::Password | Field::Confirm) {
            return;
        }
        *error = None;
        match focus {
            Field::Name => append_utf16_limited(name, &text, 20),
            Field::Password => append_utf16_limited(password, &text, 128),
            Field::Confirm => append_utf16_limited(confirm, &text, 128),
        }
        self.update_existing();
        self.repaint();
    }

    fn on_timer(&mut self, id: usize) {
        if id == TIMER_SPIN {
            self.spin = self.spin.wrapping_add(1);
            self.repaint();
        } else if id == TIMER_TOAST {
            if self.toast.is_none()
                || self
                    .toast
                    .as_ref()
                    .is_some_and(|t| Instant::now() >= t.until)
            {
                self.toast = None;
                unsafe {
                    let _ = KillTimer(Some(self.hwnd), TIMER_TOAST);
                }
            }
            self.repaint();
        }
    }

    fn update_existing(&mut self) {
        let Some(Modal::Account {
            name,
            existing,
            ours,
            ..
        }) = self.modal.as_mut()
        else {
            return;
        };
        let name = name.trim();
        *existing = sys::user_exists(name);
        *ours = *existing && env::account_is_ours(name);
    }

    fn hit_at(&self, x: f32, y: f32) -> Option<Click> {
        if let Some(m) = &self.modal {
            let w = self.pixel_w as f32 / self.dpi.max(0.5);
            let h = self.pixel_h as f32 / self.dpi.max(0.5);
            let l = layout::modal(m.kind(), w, h);
            if l.primary.contains(x, y) {
                return Some(Click::ModalPrimary);
            }
            if l.secondary.contains(x, y) {
                return Some(Click::ModalSecondary);
            }
            if matches!(m, Modal::Account { .. }) {
                if l.field_name.contains(x, y) {
                    return Some(Click::FieldName);
                }
                if l.field_password.contains(x, y) {
                    return Some(Click::FieldPassword);
                }
                if l.field_confirm.contains(x, y) {
                    return Some(Click::FieldConfirm);
                }
            }
            return None;
        }

        let w = self.pixel_w as f32 / self.dpi.max(0.5);
        let h = self.pixel_h as f32 / self.dpi.max(0.5);
        let mut l = layout::main(w, h);
        l.shift_content(self.main_scroll);
        // footer 固定在最上层：小窗口内容滚到 footer 下方时，不能误命中被遮住的“卸载”。
        if y >= l.footer.y {
            return [(Click::Disclaimer, l.disclaimer), (Click::Log, l.log)]
                .into_iter()
                .find(|(_, r)| r.contains(x, y))
                .map(|(id, _)| id);
        }
        let items = [
            (Click::Enable, l.enable),
            (Click::Check, l.check),
            (Click::Details, l.details),
            (Click::Prepare, l.prepare),
            (Click::Cleanup, l.cleanup),
            (Click::Uninstall, l.uninstall),
        ];
        items
            .iter()
            .find(|(_, r)| r.contains(x, y))
            .map(|(id, _)| *id)
    }

    fn activate(&mut self, click: Click) {
        if self.busy.is_some()
            && !matches!(
                click,
                Click::Details
                    | Click::Log
                    | Click::Disclaimer
                    | Click::ModalPrimary
                    | Click::ModalSecondary
            )
        {
            self.show_message(
                "操作进行中",
                "请等待当前操作完成；完成后可关闭窗口。",
                false,
            );
            return;
        }
        match click {
            Click::Enable => self.require_consent(Pending::Enable),
            Click::Check => self.spawn(Job::Check),
            Click::Details => {
                self.modal = Some(Modal::Details {
                    title: "当前状态详情".into(),
                    text: install::details_text(),
                    scroll: 0.0,
                    error: false,
                });
            }
            Click::Prepare => {
                if !self.preview {
                    if let Err(e) = env::ensure_data_dir() {
                        self.show_message("无法修复数据目录权限", &e, true);
                        return;
                    }
                }
                match HostProfile::detect() {
                    Ok(host) => {
                        if let Verdict::Unsupported(m) = host.verdict() {
                            self.show_message("当前系统不支持", &m, true);
                            return;
                        }
                    }
                    Err(e) => {
                        self.show_message("无法识别当前系统", e.message(), true);
                        return;
                    }
                }
                let name = env::recorded_account();
                let existing = sys::user_exists(&name);
                let ours = existing && env::account_is_ours(&name);
                self.modal = Some(Modal::Account {
                    name,
                    password: String::new(),
                    confirm: String::new(),
                    focus: Field::Name,
                    error: None,
                    existing,
                    ours,
                });
            }
            Click::Cleanup => {
                // 旧版本可能已把状态文件的访问权剥掉；尽力修复，失败也继续尝试读取。
                if !self.preview {
                    let _ = env::ensure_data_dir();
                }
                let state = match env::load_state() {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        self.show_message(
                            "没有可清理的记录",
                            "没有找到 prepare-state.json，系统开关无需还原。",
                            false,
                        );
                        return;
                    }
                    Err(e) => {
                        self.show_message(
                            "状态文件无法读取",
                            &format!(
                                "{e}\n\n请先确认程序以管理员运行、没有其它进程占用该文件；只有确认文件已损坏时，才备份后删除它。"
                            ),
                            true,
                        );
                        return;
                    }
                };
                let body = if let Some(account) = state.test_user.as_deref() {
                    let exists = sys::user_exists(account);
                    let will_delete = if exists {
                        env::account_is_ours(account)
                    } else {
                        state.created_user == Some(true)
                    };
                    if will_delete {
                        format!(
                            "将注销 {account} 的会话，并删除本工具创建的账户、用户配置文件与组成员关系；\n然后把 RDP 开关和防火墙还原为首次记录的值。\n\n如果当前通过远程桌面运行，为避免断开自身会话，可能保留 TermService 运行。"
                        )
                    } else {
                        format!(
                            "将注销 {account} 的会话，但保留该账户本身（它不是本工具创建的）；\n只移除本工具加入的 Remote Desktop Users 组成员关系，并还原 RDP 开关与防火墙。\n\n如果当前通过远程桌面运行，为避免断开自身会话，可能保留 TermService 运行。"
                        )
                    }
                } else {
                    "本次只还原「一键启用」时开启的 RDP 开关与自建防火墙规则；不会删除任何账户。\n\n如果当前通过远程桌面运行，为避免断开自身会话，可能保留 TermService 运行。".to_string()
                };
                self.modal = Some(Modal::Confirm {
                    title: "清理远程账户环境".into(),
                    body,
                    danger: true,
                    pending: Pending::Cleanup,
                    scroll: 0.0,
                });
            }
            Click::Uninstall => {
                if !self.preview {
                    let _ = env::ensure_data_dir();
                }
                match env::load_state() {
                    Ok(Some(_)) => {
                        self.show_message(
                            "请先清理环境",
                            "检测到尚未还原的 RDP 开关、防火墙或测试账户。\n请先点击「清理环境」，完成后再卸载。",
                            true,
                        );
                        return;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.show_message(
                            "状态文件无法读取",
                            &format!(
                                "{e}\n\n请先以管理员运行并关闭占用该文件的程序；修复读写权限后重试。"
                            ),
                            true,
                        );
                        return;
                    }
                }
                self.modal = Some(Modal::Confirm {
                    title: "卸载 rdpmulti".into(),
                    body: "将删除 SYSTEM 开机任务、安装目录中的 rdpmulti.exe 与 plan.json，以及 %ProgramData%\\rdpmulti 下的缓存与暂存数据；补丁不再自动应用。\n当前 TermService 中的内存补丁会在服务重启后消失。".into(),
                    danger: true,
                    pending: Pending::Uninstall,
                    scroll: 0.0,
                });
            }
            Click::Log => {
                self.modal = Some(Modal::Log { scroll: 0.0 });
            }
            Click::Disclaimer => {
                self.modal = Some(Modal::Details {
                    title: "免责声明".into(),
                    text: DISCLAIMER.to_string(),
                    scroll: 0.0,
                    error: false,
                });
            }
            Click::ModalPrimary => self.modal_primary(),
            Click::ModalSecondary => {
                self.modal = None;
                self.flush_pending_result();
                self.repaint();
            }
            Click::FieldName | Click::FieldPassword | Click::FieldConfirm => {}
        }
        self.repaint();
    }

    fn modal_primary(&mut self) {
        let Some(modal) = self.modal.take() else {
            return;
        };
        match modal {
            Modal::Message { .. } => self.flush_pending_result(),
            Modal::Details { .. } | Modal::Log { .. } => self.flush_pending_result(),
            Modal::Consent { pending, .. } => {
                self.consent_seen = true;
                self.execute(pending);
            }
            Modal::Confirm { pending, .. } => {
                self.require_consent(pending);
            }
            Modal::Account {
                name,
                password,
                confirm,
                ..
            } => {
                let name = name.trim().to_string();
                if let Err(e) = env::validate_account_name(&name) {
                    let existing = sys::user_exists(&name);
                    let ours = existing && env::account_is_ours(&name);
                    self.modal = Some(Modal::Account {
                        name,
                        password,
                        confirm,
                        focus: Field::Name,
                        error: Some(e.into()),
                        existing,
                        ours,
                    });
                    return;
                }
                let existing = sys::user_exists(&name);
                let ours = existing && env::account_is_ours(&name);
                if !existing && password.is_empty() {
                    self.modal = Some(Modal::Account {
                        name,
                        password,
                        confirm,
                        focus: Field::Password,
                        error: Some("新账户需要设置密码".into()),
                        existing,
                        ours,
                    });
                    return;
                }
                // 已存在账户：密码留空表示保持不变；填写则用于重置密码。
                if !password.is_empty() && password != confirm {
                    self.modal = Some(Modal::Account {
                        name,
                        password,
                        confirm,
                        focus: Field::Confirm,
                        error: Some("两次输入的密码不一致".into()),
                        existing,
                        ours,
                    });
                    return;
                }
                self.require_consent(Pending::Prepare { name, password });
            }
        }
        self.repaint();
    }

    fn require_consent(&mut self, pending: Pending) {
        if self.consent_seen {
            self.execute(pending);
        } else {
            self.modal = Some(Modal::Consent {
                pending,
                scroll: 0.0,
            });
            self.repaint();
        }
    }

    fn execute(&mut self, pending: Pending) {
        if self.preview {
            self.show_message(
                "预览模式",
                "当前为界面预览模式，没有执行任何系统修改。",
                false,
            );
            return;
        }
        match pending {
            Pending::Enable => self.spawn(Job::Enable),
            Pending::Prepare { name, password } => self.spawn(Job::Prepare { name, password }),
            Pending::Cleanup => self.spawn(Job::Cleanup),
            Pending::Uninstall => self.spawn(Job::Uninstall),
        }
    }

    fn show_message(&mut self, title: &str, body: &str, error: bool) {
        self.modal = Some(Modal::Message {
            title: title.to_string(),
            body: body.to_string(),
            error,
            scroll: 0.0,
        });
        self.repaint();
    }

    fn toast(&mut self, text: String, error: bool) {
        let seconds = if error { 15 } else { 12 };
        self.toast = Some(Toast {
            text,
            error,
            until: Instant::now() + Duration::from_secs(seconds),
        });
        unsafe {
            let _ = KillTimer(Some(self.hwnd), TIMER_TOAST);
            SetTimer(Some(self.hwnd), TIMER_TOAST, 1000, None);
        }
        self.repaint();
    }

    fn spawn(&mut self, job: Job) {
        if self.busy.is_some() {
            return;
        }
        let label = match &job {
            Job::Refresh => "刷新状态",
            Job::Check => "检查状态",
            Job::Enable => "一键启用",
            Job::Prepare { .. } => "准备远程账户",
            Job::Cleanup => "清理环境",
            Job::Uninstall => "卸载",
        };
        self.busy = Some(Busy {
            label: label.into(),
            step: "准备中".into(),
        });
        // 刷新状态不应该清掉刚显示的操作结果提示。
        if !matches!(&job, Job::Refresh) && self.toast.take().is_some() {
            unsafe {
                let _ = KillTimer(Some(self.hwnd), TIMER_TOAST);
            }
        }
        unsafe {
            SetTimer(Some(self.hwnd), TIMER_SPIN, 80, None);
        }
        self.repaint();

        let tx = self.tx.clone();
        let hwnd = self.hwnd.0 as isize;
        std::thread::spawn(move || {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            }
            let progress = |s: &str| {
                let _ = tx.send(Event::Progress(s.to_string()));
                wake(hwnd);
            };
            let (result, status) = run_job(job, &progress);
            let _ = tx.send(Event::Done(Box::new(Done { result, status })));
            wake(hwnd);
            unsafe { CoUninitialize() };
        });
    }

    fn drain_events(&mut self) {
        let mut refresh = false;
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Progress(step) => {
                    if let Some(b) = self.busy.as_mut() {
                        b.step = step.clone();
                    }
                    self.log.push(format!("· {step}"));
                }
                Event::Done(done) => {
                    self.busy = None;
                    unsafe {
                        let _ = KillTimer(Some(self.hwnd), TIMER_SPIN);
                    }
                    let had_status = done.status.is_some();
                    if let Some(status) = done.status {
                        self.status = status;
                    } else {
                        refresh = true;
                    }
                    match done.result {
                        Ok(msg) => {
                            if !msg.is_empty() {
                                self.log.push(format!("✓ {msg}"));
                                self.present_result("操作完成", msg, false);
                            }
                            if !had_status {
                                refresh = true;
                            }
                        }
                        Err(e) => {
                            self.log.push(format!("✗ {e}"));
                            self.present_result("操作未完成", e, true);
                        }
                    }
                }
            }
        }
        if refresh && self.busy.is_none() {
            self.spawn(Job::Refresh);
        }
        self.repaint();
    }
}

fn wake(hwnd: isize) {
    unsafe {
        let _ = PostMessageW(
            Some(HWND(hwnd as *mut c_void)),
            WM_APP_DONE,
            WPARAM(0),
            LPARAM(0),
        );
    }
}

fn run_job(job: Job, progress: &dyn Fn(&str)) -> (Result<String, String>, Option<Status>) {
    match job {
        Job::Refresh => (Ok(String::new()), Some(build_status())),
        Job::Check => {
            let status = build_status();
            let result = if status.patch_ok {
                Ok("检查完成：补丁已生效。".into())
            } else if !status.capable {
                Err(status.verdict.clone())
            } else if status.patch_pending {
                Ok("远程桌面尚未就绪；点击“一键启用”会自动开启并应用补丁。".into())
            } else {
                Ok(format!("{}；可点击“一键启用”。", status.patch))
            };
            (result, Some(status))
        }
        Job::Enable => (enable_all(progress), None),
        Job::Prepare { name, password } => (prepare_env(&name, &password, progress), None),
        Job::Cleanup => (env::cleanup(progress), None),
        Job::Uninstall => (install::uninstall(progress), None),
    }
}

fn build_status() -> Status {
    let mut s = Status {
        install: if win::is_installed() {
            win::install_dir().display().to_string()
        } else {
            "未安装".into()
        },
        task: task::state_text().into(),
        ready: true,
        ..Default::default()
    };
    if let Ok(Some(st)) = env::load_state() {
        if let Some(name) = st.test_user {
            s.account = name;
        }
        let targets = env::connection_targets();
        if !targets.is_empty() {
            // 主界面必须能直接看到全部地址（手机热点/虚拟网卡并存时尤其重要）。
            s.targets = targets.join(" 或 ");
        }
    }
    match HostProfile::detect() {
        Ok(host) => {
            s.os_line = host.os_line();
            s.capable = matches!(host.verdict(), Verdict::Capable);
            s.verdict = match host.verdict() {
                Verdict::Capable => "支持".into(),
                Verdict::Unsupported(m) => m,
            };
            crate::proc::enable_debug_privilege();
            let service = if host.service.running {
                "运行中"
            } else {
                "已停止"
            };
            let module =
                host.service
                    .pid
                    .map(|pid| match crate::proc::find_module(pid, "termsrv.dll") {
                        Ok(Some(_)) => Ok(true),
                        Ok(None) => Ok(false),
                        Err(e) => Err(e.message().to_string()),
                    });
            let rdp = if host.rdp_deny.unwrap_or(1) != 0 {
                "RDP 未开启"
            } else if host.listener_rdp != Some(true) {
                "RDP 已开启，未监听"
            } else {
                match module {
                    Some(Ok(true)) => "RDP 已就绪",
                    Some(Ok(false)) => "RDP 已开启，模块未加载",
                    Some(Err(_)) => "RDP 已开启，模块状态未知",
                    None => "RDP 已开启，模块状态未知",
                }
            };
            s.service = format!("{service} · {rdp}");

            let plan_path = install::plan_source_for_gui();
            // 未安装时暂存目录里的 plan 来源不可信，不参与状态展示或后续复用。
            let plan = if crate::win::installed_exe().is_file() {
                Plan::load(&plan_path).ok()
            } else {
                None
            };
            s.module = match &plan {
                Some(p) if p.module.sha256.eq_ignore_ascii_case(&host.module.sha256) => {
                    "✓ 已适配".into()
                }
                Some(_) => "✗ 需重新适配".into(),
                None => {
                    s.module_pending = true;
                    "待一键启用".into()
                }
            };

            // 补丁在内存不等于“已启用”：RDP 被外部关闭或开机任务失效时不能显示绿色已启用。
            if s.patch_ok && (host.rdp_deny.unwrap_or(1) != 0 || host.listener_rdp != Some(true)) {
                s.patch_ok = false;
                s.patch.push_str("（RDP 未开启）");
            } else if s.patch_ok && !matches!(task::state_text(), "已注册" | "运行中") {
                s.patch_ok = false;
                s.patch.push_str("（开机任务异常）");
            }

            if preview_mode() {
                s.patch = "预览模式（未读取内存）".into();
            } else if !crate::win::installed_exe().is_file() {
                // 未安装时不存在可信计划，不要把 staging 路径当成错误展示。
                s.patch = "待一键启用".into();
                s.patch_pending = true;
            } else {
                match check::run(&host, plan.as_ref(), &plan_path) {
                    Ok(c) => match c.state {
                        CheckState::Applied => {
                            s.patch = format!("{}/{} 已应用", c.total, c.total);
                            s.patch_ok = true;
                        }
                        CheckState::NotApplied => s.patch = format!("0/{} 已应用", c.total),
                        CheckState::Partial(n) => s.patch = format!("{n}/{} 已应用", c.total),
                        CheckState::Unsupported(Unsupported::ModuleNotLoaded) => {
                            s.patch = "待启用（termsrv.dll 未加载）".into();
                            s.patch_pending = true;
                        }
                        CheckState::Unsupported(u) => s.patch = u.message().to_string(),
                    },
                    Err(e) => s.patch = e.message().to_string(),
                }
            }
        }
        Err(e) => {
            s.os_line = "无法读取主机信息".into();
            s.verdict = e.message().to_string();
            s.module = "—".into();
            s.service = "—".into();
            s.patch = "—".into();
        }
    }
    s
}

fn enable_all(progress: &dyn Fn(&str)) -> Result<String, String> {
    progress("识别当前主机");
    let mut host = HostProfile::detect().map_err(|e| e.message().to_string())?;
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(m);
    }

    // 先完成计划定位，再做会改系统状态的 RDP/服务准备；避免联网定位失败却已放开 RDP。
    let plan_path = install::plan_source_for_gui();
    let staging = plan_path == install::staging_plan();
    if staging {
        install::prepare_staging_dir()?;
    }
    // 暂存目录中的 plan 永远不会被信任：它可能由标准用户在首次安装前预置。
    // 只有安装目录里的 plan（Administrators ACL）才允许直接复用。
    let valid = !staging
        && Plan::load(&plan_path)
            .ok()
            .is_some_and(|p| p.validate(&host, &host.module.pe).is_ok());
    if !valid {
        progress("定位补丁点（按 RSDS 精确匹配 PDB；符号或结构缺失即拒绝）");
        let inv = crate::cli::Invocation {
            command: crate::cli::Command::Resolve,
            plan: plan_path.clone(),
            out: plan_path.clone(),
            sym_dir: None,
            pdb: None,
            offline: false,
        };
        crate::resolve::run_with(&inv, &host).map_err(|e| e.message().to_string())?;
    }

    // 先部署程序与开机任务，再改 RDP/防火墙；否则部署失败会留下“RDP 已开、任务不存在”的半配置。
    progress("部署程序、权限与开机任务");
    let dir = install::install(progress)?;

    // 旧脚本先由 prepare-env 开启 RDP 并等 termsrv.dll 加载，再 apply。
    // 这里把同一前置补齐，否则服务即便“运行中”，模块也可能尚未加载。
    progress("检查远程桌面环境");
    let restarted = env::ensure_rdp_ready(&host, progress)?;
    if restarted {
        progress("TermService 已重启，重新读取主机状态");
    }
    host = HostProfile::detect().map_err(|e| e.message().to_string())?;
    if let Verdict::Unsupported(m) = host.verdict() {
        return Err(m);
    }

    progress("以 SYSTEM 身份应用内存补丁");
    env::clear_apply_error();
    let run_task = |progress: &dyn Fn(&str)| -> Result<i32, String> {
        let before = task::run_now()?;
        if let Err(e) = task::wait_started(before, Duration::from_secs(10)) {
            // 任务可能已排队或刚结束；以 wait_idle + 回读校验为准，不在这里误报失败。
            progress(&format!("任务启动较慢：{e}；继续等待任务完成"));
        }
        task::wait_idle(Duration::from_secs(120))?;
        Ok(task::last_result().unwrap_or(-1))
    };
    let code = run_task(progress)?;

    progress("回读校验");
    let check_host = HostProfile::detect().map_err(|e| e.message().to_string())?;
    let plan = Plan::load(&win::installed_plan()).map_err(|e| e.message().to_string())?;
    let chk = check::run(&check_host, Some(&plan), &win::installed_plan())
        .map_err(|e| e.message().to_string())?;

    let detail = env::last_apply_error().unwrap_or_default();
    match chk.state {
        CheckState::Applied => {
            let targets = env::connection_targets();
            Ok(format!(
                "补丁已生效（{}/{}）。\n连接地址：{}\n安装目录：{}",
                chk.total,
                chk.total,
                if targets.is_empty() {
                    "未找到可用 IPv4 地址".to_string()
                } else {
                    targets.join(" 或 ")
                },
                dir.display()
            ))
        }
        CheckState::NotApplied if !detail.is_empty() => Err(format!(
            "计划任务已执行（退出码 {code}），但补丁未生效。\n{detail}"
        )),
        CheckState::NotApplied => Err(format!(
            "计划任务已执行（退出码 {code}），但补丁未生效。请查看详情或重试。"
        )),
        CheckState::Partial(n) => Err(format!("只有 {n}/{} 项生效，请重试。", chk.total)),
        CheckState::Unsupported(Unsupported::ModuleNotLoaded) => Err(
            "TermService 仍未加载 termsrv.dll。请重启电脑后重试，或查看详情确认系统策略。".into(),
        ),
        CheckState::Unsupported(u) => Err(u.message().to_string()),
    }
}

fn prepare_env(name: &str, password: &str, progress: &dyn Fn(&str)) -> Result<String, String> {
    let report: PrepReport = env::prepare(name, password, progress)?;
    let mut out = format!(
        "远程账户 {} 已准备好（{}）。\n连接地址：{}",
        report.account,
        if report.created {
            "由本工具创建"
        } else {
            "既有账户，未删除"
        },
        report.targets.join(" 或 ")
    );
    if report.service_restarted {
        out.push_str("\nTermService 已重启，之前的内存补丁已失效；请点击“一键启用”重新应用。");
    }
    out.push_str("\n请从另一台设备连接，不要使用 localhost。");
    out.push_str(
        "\n若连接时提示“其他用户已登录”，说明内存补丁尚未生效；请先点“一键启用”，确认状态显示“补丁已生效”。",
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_pill_states() {
        let t = Theme::from_system();
        let mut s = Status {
            capable: false,
            ..Default::default()
        };
        assert_eq!(s.pill(&t).0, "检测中");
        s.ready = true;
        assert_eq!(s.pill(&t).0, "不可用");
        s.capable = true;
        s.module_pending = true;
        assert_eq!(s.pill(&t).0, "待启用");
        s.module_pending = false;
        assert_eq!(s.pill(&t).0, "待应用");
        s.patch_ok = true;
        assert_eq!(s.pill(&t).0, "已启用");
    }
}

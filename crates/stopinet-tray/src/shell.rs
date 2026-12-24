//! The Win32 side of the tray icon: a hidden window that owns the icon in
//! the notification area, its menu and the message loop, plus the few
//! shell calls the tray needs. The `unsafe` code of the tray is here, in
//! [`crate::theme`], [`crate::proxy`] and [`crate::settings`].
//!
//! The process is per-monitor DPI aware, so the cursor, the icon and the
//! taskbar are all in physical pixels when the menu is placed.
//!
//! Everything about the window runs on the thread that calls [`run`].
//! Other threads only post [`Notifier::notify`] to it.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::{mem, ptr};

use stopinet_core::TRAY_WINDOW_CLASS;
use stopinet_win::adapter::Win32Error;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CANCELLED, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, GetDC, HBITMAP, MONITOR_DEFAULTTOPRIMARY, MonitorFromPoint, ReleaseDC,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, GetDpiForWindow,
    GetSystemMetricsForDpi, MDT_EFFECTIVE_DPI, SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Shell::{
    ABE_BOTTOM, ABE_LEFT, ABE_RIGHT, ABE_TOP, ABM_GETTASKBARPOS, APPBARDATA, NIF_ICON, NIF_MESSAGE,
    NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_SELECT,
    NOTIFYICON_VERSION_4, NOTIFYICONDATAW, NOTIFYICONIDENTIFIER, SEE_MASK_NOASYNC, SHAppBarMessage,
    SHELLEXECUTEINFOW, Shell_NotifyIconGetRect, Shell_NotifyIconW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ChangeWindowMessageFilterEx, CreateIconIndirect, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    GetMessageW, HICON, HMENU, ICONINFO, IDYES, InsertMenuItemW, KillTimer, MB_DEFBUTTON2,
    MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_YESNO, MENUITEMINFOW,
    MESSAGEBOX_RESULT, MESSAGEBOX_STYLE, MFS_CHECKED, MFS_DISABLED, MFT_RADIOCHECK, MFT_SEPARATOR,
    MIIM_FTYPE, MIIM_ID, MIIM_STATE, MIIM_STRING, MIIM_SUBMENU, MSG, MSGFLT_ALLOW, MessageBoxW,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SM_CXSMICON,
    SW_SHOWNORMAL, SetForegroundWindow, SetTimer, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTALIGN, TPM_RIGHTBUTTON, TPM_VERTICAL, TPMPARAMS, TrackPopupMenuEx, TranslateMessage,
    WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_DISPLAYCHANGE, WM_DPICHANGED, WM_NULL, WM_SETTINGCHANGE,
    WM_TIMER, WNDCLASSEXW, WS_OVERLAPPED,
};

use crate::lang::Lang;
use crate::place::{self, Edge, Placement, Rect};
use crate::theme;
use crate::view::{Action, Color, Entry, View};

/// Callback message of the notification area icon.
const WM_TRAY: u32 = WM_APP + 1;
/// Another thread put a new view into the shared state.
const WM_REFRESH: u32 = WM_APP + 2;
/// `NIN_SELECT | NINF_KEY`: the icon was chosen with the keyboard.
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const ICON_ID: u32 = 1;
/// Timer that runs only while the shell has not taken the icon.
const RETRY_TIMER: usize = 1;
const RETRY_MILLISECONDS: u32 = 1000;

/// Message that Explorer broadcasts when it has created the taskbar anew,
/// for example after a crash; the icon has to be added again.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

type Handler = Rc<dyn Fn(Action, Notifier)>;

struct App {
    window: HWND,
    /// Icons for the current scale of the screen.
    icons: Rc<Icons>,
    /// The icons that the shell took last. After a change of the scale they
    /// stay alive until it has taken a new one.
    on_shell: Option<Rc<Icons>>,
    /// The shell confirmed the icon and the version of its messages.
    placed: bool,
    latest: Arc<Mutex<View>>,
    /// What the icon shows now.
    shown: View,
    /// Whether the mode follows the system proxy, for the menu.
    follow: Arc<AtomicBool>,
    handler: Handler,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Lets other threads tell the window that the shared view changed.
#[derive(Debug, Clone, Copy)]
pub struct Notifier(usize);

impl Notifier {
    /// Returns `false` once the window is gone.
    pub fn notify(self) -> bool {
        // SAFETY: posting to a window that no longer exists fails harmlessly.
        unsafe { PostMessageW(self.0 as HWND, WM_REFRESH, 0, 0) != 0 }
    }
}

/// Holds the single-instance mutex of the session while it lives.
#[derive(Debug)]
pub struct Instance {
    _mutex: Option<OwnedHandle>,
}

/// `None` if the tray already runs in this session.
pub fn first_instance() -> Option<Instance> {
    let name = wide(&format!("Local\\{TRAY_WINDOW_CLASS}"));
    // SAFETY: `name` is NUL-terminated; no security attributes.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    // SAFETY: no preconditions; read right after the call.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if handle.is_null() {
        // Without the mutex a second icon is possible, which does no harm.
        return Some(Instance { _mutex: None });
    }
    // SAFETY: a new handle that nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    (!existed).then_some(Instance {
        _mutex: Some(handle),
    })
}

/// Creates the window and the icon, calls `start` with a [`Notifier`] and
/// runs the message loop until the icon is closed. `follow` is shown in the
/// menu. `handler` gets the menu choices other than [`Action::Close`], on
/// this thread.
pub fn run(
    latest: Arc<Mutex<View>>,
    follow: Arc<AtomicBool>,
    start: impl FnOnce(Notifier),
    handler: impl Fn(Action, Notifier) + 'static,
) -> Result<(), Win32Error> {
    // SAFETY: no preconditions; fails harmlessly if already set.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };

    let taskbar = wide("TaskbarCreated");
    // SAFETY: `taskbar` is NUL-terminated.
    TASKBAR_CREATED.store(
        unsafe { RegisterWindowMessageW(taskbar.as_ptr()) },
        Ordering::Relaxed,
    );
    let window = create_window()?;
    theme::follow_system(window);
    let icons = Rc::new(Icons::create(icon_size(window))?);
    let notifier = Notifier(window as usize);

    let shown = latest
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    APP.with(|app| {
        *app.borrow_mut() = Some(App {
            window,
            icons,
            on_shell: None,
            placed: false,
            latest,
            shown,
            follow,
            handler: Rc::new(handler),
        });
    });
    // At sign-in the taskbar may not exist yet or may be busy; then the
    // timer or TaskbarCreated adds the icon later.
    show_icon();
    start(notifier);

    // SAFETY: `MSG` is plain data.
    let mut message: MSG = unsafe { mem::zeroed() };
    // SAFETY: `message` is a valid out pointer; the loop ends on WM_QUIT
    // (0) or an error (-1).
    while unsafe { GetMessageW(&mut message, ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: `message` came from `GetMessageW`.
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    APP.with(|app| app.borrow_mut().take());
    Ok(())
}

/// Runs `f` with the state of the window, if it exists. Must not be held
/// across a modal loop such as a menu, which dispatches messages to the
/// window again.
fn with_app<T>(f: impl FnOnce(&mut App) -> T) -> Option<T> {
    APP.with(|app| app.borrow_mut().as_mut().map(f))
}

fn create_window() -> Result<HWND, Win32Error> {
    // SAFETY: null asks for the module of this program.
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    let class = wide(TRAY_WINDOW_CLASS);
    let info = WNDCLASSEXW {
        cbSize: mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        // SAFETY: the other fields are optional and may be zero.
        ..unsafe { mem::zeroed() }
    };
    // SAFETY: `info` and the class name outlive the call.
    if unsafe { RegisterClassExW(&info) } == 0 {
        return Err(last_error("RegisterClassExW"));
    }
    let title = wide("stop-internet");
    // SAFETY: the class is registered, the strings are NUL-terminated. The
    // window is never shown: it exists for the icon, the menu and
    // `WM_CLOSE` from the installer.
    let window = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        )
    };
    if window.is_null() {
        return Err(last_error("CreateWindowExW"));
    }
    // If the tray runs elevated, Explorer may still announce a new taskbar.
    // SAFETY: `window` is ours; no extra filter information is asked for.
    unsafe {
        ChangeWindowMessageFilterEx(
            window,
            TASKBAR_CREATED.load(Ordering::Relaxed),
            MSGFLT_ALLOW,
            ptr::null_mut(),
        )
    };
    Ok(window)
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_TRAY => {
            // With NOTIFYICON_VERSION_4 the event is in the low word of
            // `lparam`. The anchor point in `wparam` is not used: the menu
            // is placed from the cursor, the icon and the taskbar.
            let event = (lparam & 0xffff) as u32;
            if matches!(event, WM_CONTEXTMENU | NIN_SELECT | NIN_KEYSELECT) {
                show_menu(window);
            }
            0
        }
        WM_REFRESH => {
            if with_app(App::take_latest) == Some(true) {
                show_icon();
            }
            0
        }
        WM_TIMER if wparam == RETRY_TIMER => {
            show_icon();
            0
        }
        // The scale of the screen may be another one now, and with it the
        // size of the icon.
        WM_DPICHANGED | WM_DISPLAYCHANGE => {
            show_icon();
            0
        }
        WM_SETTINGCHANGE => {
            // SAFETY: for WM_SETTINGCHANGE `lparam` is null or points to the
            // NUL-terminated name of the changed setting.
            if unsafe { setting_name(lparam) }.as_deref() == Some("ImmersiveColorSet") {
                theme::changed();
            }
            0
        }
        WM_DESTROY => {
            remove_icon();
            // SAFETY: no preconditions.
            unsafe { PostQuitMessage(0) };
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            // Windows also sends this when the scale of the primary monitor
            // has changed; the icon may still be there then.
            with_app(|app| app.placed = false);
            show_icon();
            0
        }
        // SAFETY: the arguments are those of this call.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

/// Name of the setting in a WM_SETTINGCHANGE message, if it has one.
///
/// # Safety
///
/// `lparam` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn setting_name(lparam: LPARAM) -> Option<String> {
    let text = lparam as *const u16;
    if text.is_null() {
        return None;
    }
    // Names of interest are short; stop looking after 64 characters.
    let mut length = 0;
    // SAFETY: the string is NUL-terminated, and reading stops at the NUL.
    while length < 64 && unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` characters were just read.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    Some(String::from_utf16_lossy(units))
}

impl App {
    /// Takes the latest view; returns whether it differs from the shown one.
    fn take_latest(&mut self) -> bool {
        let latest = self
            .latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let changed = latest != self.shown;
        self.shown = latest;
        changed
    }

    /// Draws the icons again if the scale of the screen has changed. If that
    /// fails, the old ones stay: a blurred icon is better than none.
    fn fit_icons(&mut self) {
        let size = icon_size(self.window);
        if size == self.icons.size {
            return;
        }
        if let Ok(icons) = Icons::create(size) {
            self.icons = Rc::new(icons);
        }
    }

    /// What the notification area needs to know about the icon.
    fn icon_data(&self, command: u32) -> NOTIFYICONDATAW {
        // SAFETY: `NOTIFYICONDATAW` is plain data.
        let mut data: NOTIFYICONDATAW = unsafe { mem::zeroed() };
        data.cbSize = mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.window;
        data.uID = ICON_ID;
        if command != NIM_DELETE {
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            data.uCallbackMessage = WM_TRAY;
            data.hIcon = self.icons.get(self.shown.color());
            let tip: Vec<u16> = self.shown.tooltip(Lang::current()).encode_utf16().collect();
            let length = tip.len().min(data.szTip.len() - 1);
            data.szTip[..length].copy_from_slice(&tip[..length]);
        }
        data
    }
}

/// Brings the icon in the notification area up to date, in the size for the
/// current scale of the screen, and adds it if it is not there. While the
/// shell does not take it, a timer tries again every second.
///
/// The state of the window is not borrowed during the calls to the shell: it
/// may send messages to the window while it handles them.
fn show_icon() {
    let Some((window, mut data, icons, placed)) = with_app(|app| {
        app.fit_icons();
        (
            app.window,
            app.icon_data(NIM_MODIFY),
            Rc::clone(&app.icons),
            app.placed,
        )
    }) else {
        return;
    };
    let placed = place_icon(placed, |command| {
        if command == NIM_SETVERSION {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        }
        // SAFETY: `data` describes the icon of this window; `icons` keeps
        // its handle alive during the call.
        unsafe { Shell_NotifyIconW(command, &data) != 0 }
    });
    let done = with_app(|app| {
        app.placed = placed;
        // A message handled during the calls may have changed the size.
        let current = Rc::ptr_eq(&app.icons, &icons);
        if placed {
            app.on_shell = Some(icons);
        }
        placed && current
    });
    // SAFETY: `window` is ours. Without a function the timer posts WM_TIMER
    // to it; stopping a timer that does not run fails harmlessly.
    unsafe {
        if done == Some(true) {
            KillTimer(window, RETRY_TIMER);
        } else {
            SetTimer(window, RETRY_TIMER, RETRY_MILLISECONDS, None);
        }
    }
}

/// Updates the icon or adds it, with `shell` as `Shell_NotifyIconW`.
/// `placed` says whether the shell has confirmed the icon before; returns
/// whether it has now.
fn place_icon(placed: bool, mut shell: impl FnMut(u32) -> bool) -> bool {
    // The update comes first even for an icon that was never confirmed: at
    // sign-in a busy shell can add it and still report a timeout, and
    // adding it once more would fail from then on.
    let updated = shell(NIM_MODIFY);
    if updated && placed {
        return true;
    }
    // Without the version the icon sends its messages in the old form, and
    // the menu does not open.
    (updated || shell(NIM_ADD)) && shell(NIM_SETVERSION)
}

fn remove_icon() {
    if let Some(data) = with_app(|app| app.icon_data(NIM_DELETE)) {
        // SAFETY: `data` names the icon of this window.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
    }
}

/// Size of the icon for the current scale of the primary monitor, whose
/// taskbar holds the notification area. The monitor is asked, not `window`:
/// that one is never shown and may keep the scale it was created with.
fn icon_size(window: HWND) -> i32 {
    let (mut dpi, mut vertical) = (0, 0);
    // SAFETY: the out pointers are valid; with this flag there is always a
    // monitor. `window` is ours.
    unsafe {
        let primary = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        if GetDpiForMonitor(primary, MDT_EFFECTIVE_DPI, &mut dpi, &mut vertical) != 0 {
            dpi = GetDpiForWindow(window);
        }
        GetSystemMetricsForDpi(SM_CXSMICON, dpi).max(16)
    }
}

fn show_menu(window: HWND) {
    let Some((view, follow, handler)) = with_app(|app| {
        (
            app.shown.clone(),
            app.follow.load(Ordering::Relaxed),
            Rc::clone(&app.handler),
        )
    }) else {
        return;
    };
    let mut actions = Vec::new();
    let Some(menu) = Menu::build(&view.menu(follow, Lang::current()), &mut actions) else {
        return;
    };
    let placement = menu_placement(window);
    let mut flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON;
    if placement.right_aligned {
        flags |= TPM_RIGHTALIGN;
    }
    if placement.bottom_aligned {
        flags |= TPM_BOTTOMALIGN;
    }
    if placement.vertical {
        flags |= TPM_VERTICAL;
    }
    let exclude = placement.exclude;
    let params = TPMPARAMS {
        cbSize: mem::size_of::<TPMPARAMS>() as u32,
        rcExclude: RECT {
            left: exclude.left,
            top: exclude.top,
            right: exclude.right,
            bottom: exclude.bottom,
        },
    };
    // SAFETY: `window` is ours. Without this the menu does not close when
    // the user clicks elsewhere.
    unsafe { SetForegroundWindow(window) };
    // SAFETY: `menu` is a valid popup menu and `window` its owner, `params`
    // outlives the call. It runs a modal loop and returns the chosen
    // command or 0.
    let chosen =
        unsafe { TrackPopupMenuEx(menu.0, flags, placement.x, placement.y, window, &params) };
    // SAFETY: as documented for menus of notification area icons.
    unsafe { PostMessageW(window, WM_NULL, 0, 0) };
    drop(menu);

    let action = usize::try_from(chosen)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .and_then(|index| actions.get(index).copied());
    match action {
        // SAFETY: `window` is ours; WM_DESTROY removes the icon.
        Some(Action::Close) => unsafe {
            DestroyWindow(window);
        },
        Some(action) => handler(action, Notifier(window as usize)),
        None => {}
    }
}

/// Where the menu opens, see [`place`].
fn menu_placement(window: HWND) -> Placement {
    let mut cursor = POINT { x: 0, y: 0 };
    // SAFETY: `cursor` is a valid out pointer; on failure it stays at 0, 0.
    unsafe { GetCursorPos(&mut cursor) };
    place::place((cursor.x, cursor.y), icon_rect(window), taskbar())
}

/// The icon in the notification area, or the overflow button if it is
/// hidden there.
fn icon_rect(window: HWND) -> Option<Rect> {
    let id = NOTIFYICONIDENTIFIER {
        cbSize: mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: window,
        uID: ICON_ID,
        // SAFETY: an all-zero GUID means "identified by window and id".
        guidItem: unsafe { mem::zeroed() },
    };
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `id` and `rect` are valid for the call.
    let found = unsafe { Shell_NotifyIconGetRect(&id, &mut rect) } == 0;
    found.then(|| to_rect(&rect))
}

/// The taskbar and the screen edge it is on.
fn taskbar() -> Option<(Rect, Edge)> {
    // SAFETY: `APPBARDATA` is plain data.
    let mut data: APPBARDATA = unsafe { mem::zeroed() };
    data.cbSize = mem::size_of::<APPBARDATA>() as u32;
    // SAFETY: `data` is valid for the call, which fills `rc` and `uEdge`.
    if unsafe { SHAppBarMessage(ABM_GETTASKBARPOS, &mut data) } == 0 {
        return None;
    }
    let edge = match data.uEdge {
        ABE_LEFT => Edge::Left,
        ABE_TOP => Edge::Top,
        ABE_RIGHT => Edge::Right,
        ABE_BOTTOM => Edge::Bottom,
        _ => return None,
    };
    Some((to_rect(&data.rc), edge))
}

fn to_rect(rect: &RECT) -> Rect {
    Rect {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}

/// A popup menu, destroyed with its submenus on drop.
struct Menu(HMENU);

impl Menu {
    /// Builds the menu; item ids are positions in `actions` plus one.
    fn build(entries: &[Entry], actions: &mut Vec<Action>) -> Option<Self> {
        // SAFETY: no preconditions.
        let menu = Self(unsafe { CreatePopupMenu() });
        if menu.0.is_null() {
            return None;
        }
        for (position, entry) in entries.iter().enumerate() {
            // SAFETY: `MENUITEMINFOW` is plain data.
            let mut item: MENUITEMINFOW = unsafe { mem::zeroed() };
            item.cbSize = mem::size_of::<MENUITEMINFOW>() as u32;
            let mut label = Vec::new();
            let mut submenu = None;
            match entry {
                Entry::Separator => {
                    item.fMask = MIIM_FTYPE;
                    item.fType = MFT_SEPARATOR;
                }
                Entry::Text(text) => {
                    label = wide(text);
                    item.fMask = MIIM_STRING | MIIM_STATE;
                    item.fState = MFS_DISABLED;
                }
                Entry::Item {
                    label: text,
                    action,
                    checked,
                    enabled,
                } => {
                    actions.push(*action);
                    label = wide(text);
                    item.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE | MIIM_FTYPE;
                    item.wID = actions.len() as u32;
                    item.fType = if matches!(action, Action::Choose(_)) {
                        MFT_RADIOCHECK
                    } else {
                        0
                    };
                    item.fState = state(*checked, *enabled);
                }
                Entry::Submenu {
                    label: text,
                    checked,
                    enabled,
                    entries,
                } => {
                    let inner = Self::build(entries, actions)?;
                    label = wide(text);
                    item.fMask = MIIM_SUBMENU | MIIM_STRING | MIIM_STATE;
                    item.hSubMenu = inner.0;
                    item.fState = state(*checked, *enabled);
                    submenu = Some(inner);
                }
            }
            if !label.is_empty() {
                item.dwTypeData = label.as_mut_ptr();
            }
            // SAFETY: `item` and `label` outlive the call, which copies the
            // text. Inserted by position.
            if unsafe { InsertMenuItemW(menu.0, position as u32, 1, &item) } == 0 {
                return None;
            }
            // The parent menu owns the submenu now and destroys it.
            mem::forget(submenu);
        }
        Some(menu)
    }
}

fn state(checked: bool, enabled: bool) -> u32 {
    (if checked { MFS_CHECKED } else { 0 }) | (if enabled { 0 } else { MFS_DISABLED })
}

impl Drop for Menu {
    fn drop(&mut self) {
        // SAFETY: the menu was created by `CreatePopupMenu` and is
        // destroyed once, with its submenus.
        unsafe { DestroyMenu(self.0) };
    }
}

/// The three icons in one size.
struct Icons {
    size: i32,
    handles: [HICON; 3],
}

impl Icons {
    fn create(size: i32) -> Result<Self, Win32Error> {
        let make = |color| make_icon(size, &stopinet_icon::draw(size as u32, color));
        Ok(Self {
            size,
            handles: [make(Color::Green)?, make(Color::Red)?, make(Color::Grey)?],
        })
    }

    fn get(&self, color: Color) -> HICON {
        self.handles[match color {
            Color::Green => 0,
            Color::Red => 1,
            Color::Grey => 2,
        }]
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        for icon in self.handles {
            // SAFETY: each icon came from `CreateIconIndirect` and is
            // destroyed once.
            unsafe { DestroyIcon(icon) };
        }
    }
}

/// An icon from `0xAARRGGBB` pixels, top row first.
fn make_icon(size: i32, pixels: &[u32]) -> Result<HICON, Win32Error> {
    // SAFETY: `BITMAPINFO` is plain data.
    let mut info: BITMAPINFO = unsafe { mem::zeroed() };
    info.bmiHeader = BITMAPINFOHEADER {
        biSize: mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: size,
        // Negative: the first row is the top one.
        biHeight: -size,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        // SAFETY: the other fields may be zero for an uncompressed bitmap.
        ..unsafe { mem::zeroed() }
    };
    let mut bits = ptr::null_mut();
    // SAFETY: the screen device context, released right after.
    let color = unsafe {
        let screen = GetDC(ptr::null_mut());
        let color = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
        ReleaseDC(ptr::null_mut(), screen);
        color
    };
    if color.is_null() || bits.is_null() {
        return Err(last_error("CreateDIBSection"));
    }
    let color = Bitmap(color);
    // SAFETY: the section holds `size * size` 32-bit pixels, which is the
    // length of `pixels`.
    unsafe { ptr::copy_nonoverlapping(pixels.as_ptr(), bits.cast(), pixels.len()) };

    // The alpha channel decides; the mask only has to exist. Rows of a
    // monochrome bitmap are padded to 16 bits.
    let mask_bits = vec![0u8; size as usize * (size as usize).div_ceil(16) * 2];
    // SAFETY: `mask_bits` holds a full monochrome bitmap of this size.
    let mask = Bitmap(unsafe { CreateBitmap(size, size, 1, 1, mask_bits.as_ptr().cast()) });
    if mask.0.is_null() {
        return Err(last_error("CreateBitmap"));
    }
    let icon_info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask.0,
        hbmColor: color.0,
    };
    // SAFETY: both bitmaps are valid; the icon gets copies of them.
    let icon = unsafe { CreateIconIndirect(&icon_info) };
    if icon.is_null() {
        return Err(last_error("CreateIconIndirect"));
    }
    Ok(icon)
}

/// A GDI bitmap, deleted on drop.
struct Bitmap(HBITMAP);

impl Drop for Bitmap {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the bitmap is not selected into any device context.
            unsafe { DeleteObject(self.0) };
        }
    }
}

/// Starts this program again with administrator rights, through the UAC
/// prompt. Returns `false` if the user declined. Call it on a thread of its
/// own: it waits for the prompt.
pub fn run_elevated(arguments: &str) -> Result<bool, Win32Error> {
    let program = std::env::current_exe().map_err(|e| Win32Error {
        operation: "GetModuleFileNameW",
        code: e.raw_os_error().unwrap_or_default() as u32,
    })?;
    init_com();
    let verb = wide("runas");
    let file = wide_os(program.as_os_str());
    let parameters = wide(arguments);
    // SAFETY: `SHELLEXECUTEINFOW` is plain data.
    let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
    info.cbSize = mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    // The thread may end right after the call.
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: `info` and the strings it points to outlive the call.
    if unsafe { ShellExecuteExW(&mut info) } != 0 {
        return Ok(true);
    }
    match last_error("ShellExecuteExW") {
        Win32Error {
            code: ERROR_CANCELLED,
            ..
        } => Ok(false),
        error => Err(error),
    }
}

/// Opens a file with its default program, for example the log in Notepad.
pub fn open(path: &Path) -> Result<(), Win32Error> {
    init_com();
    let verb = wide("open");
    let file = wide_os(path.as_os_str());
    // SAFETY: `SHELLEXECUTEINFOW` is plain data.
    let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
    info.cbSize = mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: `info` and the strings it points to outlive the call.
    if unsafe { ShellExecuteExW(&mut info) } != 0 {
        Ok(())
    } else {
        Err(last_error("ShellExecuteExW"))
    }
}

/// Shows a warning and waits until it is closed.
pub fn message_box(text: &str) {
    show(text, MB_OK | MB_ICONWARNING);
}

/// Shows a message and waits until it is closed.
pub fn inform(text: &str) {
    show(text, MB_OK | MB_ICONINFORMATION);
}

/// Asks a yes-or-no question, with "No" as the default button. `true` for
/// "Yes".
pub fn confirm(text: &str) -> bool {
    show(text, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES
}

fn show(text: &str, style: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    let text = wide(text);
    let title = wide("stop-internet");
    // SAFETY: both strings are NUL-terminated; no owner window.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            style | MB_SETFOREGROUND,
        )
    }
}

/// The shell wants COM on threads that call `ShellExecuteExW`.
fn init_com() {
    // SAFETY: no reserved pointer; a second call on the same thread only
    // returns S_FALSE.
    unsafe {
        CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn wide_os(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

pub(crate) fn last_error(operation: &'static str) -> Win32Error {
    // SAFETY: no preconditions.
    let code = unsafe { GetLastError() };
    Win32Error { operation, code }
}

#[cfg(test)]
mod tests {
    use stopinet_core::policy::{Mode, TunnelState};
    use stopinet_core::protocol::Status;

    use super::*;
    use crate::view::Problem;

    #[test]
    fn icons_can_be_made_in_common_sizes() {
        for size in [16, 20, 24, 32] {
            let icons = Icons::create(size).unwrap();
            assert!(icons.handles.iter().all(|icon| !icon.is_null()));
        }
    }

    /// Runs `place_icon` against a shell that answers `answers` in turn;
    /// returns the commands it got and the result.
    fn place(placed: bool, answers: &[bool]) -> (Vec<u32>, bool) {
        let mut commands = Vec::new();
        let result = place_icon(placed, |command| {
            commands.push(command);
            answers[commands.len() - 1]
        });
        assert_eq!(commands.len(), answers.len());
        (commands, result)
    }

    #[test]
    fn a_placed_icon_is_only_updated() {
        assert_eq!(place(true, &[true]), (vec![NIM_MODIFY], true));
    }

    #[test]
    fn a_missing_icon_is_added() {
        // The first time and after a restart of Explorer.
        let commands = vec![NIM_MODIFY, NIM_ADD, NIM_SETVERSION];
        for placed in [false, true] {
            assert_eq!(
                place(placed, &[false, true, true]),
                (commands.clone(), true)
            );
        }
    }

    #[test]
    fn an_icon_is_not_lost_when_the_shell_does_not_answer() {
        // No taskbar yet, or a timeout.
        assert_eq!(
            place(false, &[false, false]),
            (vec![NIM_MODIFY, NIM_ADD], false)
        );
        // The shell had added the icon in spite of the timeout.
        let commands = vec![NIM_MODIFY, NIM_SETVERSION];
        assert_eq!(place(false, &[true, true]), (commands.clone(), true));
        // Without the version the menu would not open: not done yet.
        assert_eq!(place(false, &[true, false]), (commands, false));
    }

    #[test]
    fn menus_get_one_command_per_item() {
        let view = View::Status(Status {
            mode: Mode::TunnelOnly,
            tunnel: TunnelState::Up,
            left: None,
            durations: vec![15, 60, 0],
            skipped: 0,
            version: None,
        });
        let mut actions = Vec::new();
        assert!(Menu::build(&view.menu(true, Lang::English), &mut actions).is_some());
        // The automatic choice, two modes, three durations, the log and
        // close.
        assert_eq!(actions.len(), 8);
        assert_eq!(actions.first(), Some(&Action::FollowProxy(false)));
        assert_eq!(actions.last(), Some(&Action::Close));

        let mut actions = Vec::new();
        let view = View::Unreachable(Problem::NotRunning);
        assert!(Menu::build(&view.menu(false, Lang::English), &mut actions).is_some());
        assert_eq!(actions.len(), 5);
    }
}

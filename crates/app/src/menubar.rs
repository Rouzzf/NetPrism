use netprism_core::ProxyMode;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MenuBarAction {
    TogglePopover { anchor_x: f32, anchor_y: f32 },
    #[allow(dead_code)]
    ShowWindow,
    #[allow(dead_code)]
    ToggleProxy,
    #[allow(dead_code)]
    ToggleMitm,
    #[allow(dead_code)]
    SetMode(ProxyMode),
    #[allow(dead_code)]
    ToggleTheme,
    #[allow(dead_code)]
    Quit,
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{MenuBarAction, ProxyMode};
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{NSStatusBar, NSStatusItem, NSVariableStatusItemLength};
    use objc2_foundation::{NSObject, NSString};
    use std::sync::{Mutex, OnceLock, mpsc};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObjcPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObjcSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObjcRect {
        origin: ObjcPoint,
        size: ObjcSize,
    }

    // Required for `msg_send!` return value decoding of NSRect on arm64/x86_64.
    unsafe impl objc2::encode::Encode for ObjcPoint {
        const ENCODING: objc2::encode::Encoding =
            objc2::encode::Encoding::Struct("CGPoint", &[f64::ENCODING, f64::ENCODING]);
    }
    unsafe impl objc2::encode::Encode for ObjcSize {
        const ENCODING: objc2::encode::Encoding =
            objc2::encode::Encoding::Struct("CGSize", &[f64::ENCODING, f64::ENCODING]);
    }
    unsafe impl objc2::encode::Encode for ObjcRect {
        const ENCODING: objc2::encode::Encoding =
            objc2::encode::Encoding::Struct("CGRect", &[ObjcPoint::ENCODING, ObjcSize::ENCODING]);
    }

    static TX: OnceLock<Mutex<mpsc::Sender<MenuBarAction>>> = OnceLock::new();

    fn send_action(action: MenuBarAction) {
        if let Some(m) = TX.get() {
            if let Ok(tx) = m.lock() {
                let _ = tx.send(action);
            }
        }
    }

    fn compute_button_anchor(sender: Option<&AnyObject>) -> (f32, f32) {
        let fallback = (1180.0_f32, 26.0_f32);
        let Some(btn) = sender else {
            return fallback;
        };
        unsafe {
            let win: *mut AnyObject = msg_send![btn, window];
            if win.is_null() {
                return fallback;
            }
            let frame: ObjcRect = msg_send![win, frame];
            let Some(screen_cls) = AnyClass::get(c"NSScreen") else {
                return fallback;
            };
            let screens: *mut AnyObject = msg_send![screen_cls, screens];
            if screens.is_null() {
                return fallback;
            }
            let count: usize = msg_send![screens, count];
            if count == 0 {
                return fallback;
            }
            let primary: *mut AnyObject = msg_send![screens, objectAtIndex: 0usize];
            if primary.is_null() {
                return fallback;
            }
            let p_frame: ObjcRect = msg_send![primary, frame];
            let primary_h = p_frame.size.height;
            // Convert Cocoa bottom-left origin to GPUI top-left origin.
            let center_x = frame.origin.x + frame.size.width * 0.5;
            let bottom_y_from_top = primary_h - frame.origin.y;
            let ax = center_x.max(180.0) as f32;
            let ay = bottom_y_from_top.clamp(24.0, 64.0) as f32;
            (ax, ay)
        }
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[ivars = ()]
        struct NetPrismStatusTarget;

        impl NetPrismStatusTarget {
            #[unsafe(method(onTogglePopover:))]
            fn on_toggle_popover(&self, sender: Option<&AnyObject>) {
                let (anchor_x, anchor_y) = compute_button_anchor(sender);
                send_action(MenuBarAction::TogglePopover { anchor_x, anchor_y });
            }
        }
    );

    fn load_sf_symbol(name: &str) -> Option<Retained<AnyObject>> {
        let cls = AnyClass::get(c"NSImage")?;
        let ns_name = NSString::from_str(name);
        let desc = NSString::from_str("NetPrism");
        let img: Option<Retained<AnyObject>> = unsafe {
            msg_send![
                cls,
                imageWithSystemSymbolName: &*ns_name,
                accessibilityDescription: &*desc
            ]
        };
        if let Some(ref image) = img {
            unsafe {
                let _: () = msg_send![image, setTemplate: true];
            }
        }
        img
    }

    pub struct MenuBarController {
        rx: mpsc::Receiver<MenuBarAction>,
        status_item: Retained<NSStatusItem>,
        _target: Retained<NetPrismStatusTarget>,
        has_symbol: bool,
        last_symbol_state: std::cell::Cell<u8>,
        last_speed_mode: std::cell::Cell<u8>,
        mono_font_applied: std::cell::Cell<bool>,
    }

    impl MenuBarController {
        pub fn init() -> Option<Self> {
            let mtm = MainThreadMarker::new()?;
            let (tx, rx) = mpsc::channel();
            let _ = TX.set(Mutex::new(tx));

            let bar = NSStatusBar::systemStatusBar();
            let status_item = bar.statusItemWithLength(NSVariableStatusItemLength);

            let target: Retained<NetPrismStatusTarget> = unsafe {
                msg_send![super(mtm.alloc::<NetPrismStatusTarget>().set_ivars(())), init]
            };

            let symbol = load_sf_symbol("bolt.shield.fill")
                .or_else(|| load_sf_symbol("network"))
                .or_else(|| load_sf_symbol("shield.fill"));
            let has_symbol = symbol.is_some();

            if let Some(btn) = status_item.button(mtm) {
                if let Some(ref img) = symbol {
                    unsafe {
                        let _: () = msg_send![&btn, setImage: &**img];
                        // NSImageLeft = 2
                        let _: () = msg_send![&btn, setImagePosition: 2isize];
                    }
                    btn.setTitle(&NSString::from_str(""));
                } else {
                    btn.setTitle(&NSString::from_str("◈"));
                }
                unsafe {
                    let _: () = msg_send![&btn, setTarget: &*target];
                    let _: () = msg_send![&btn, setAction: Some(sel!(onTogglePopover:))];
                }
            }

            Some(Self {
                rx,
                status_item,
                _target: target,
                has_symbol,
                last_symbol_state: std::cell::Cell::new(255),
                last_speed_mode: std::cell::Cell::new(255),
                mono_font_applied: std::cell::Cell::new(false),
            })
        }

        pub fn poll(&self) -> Vec<MenuBarAction> {
            let mut actions = Vec::new();
            while let Ok(act) = self.rx.try_recv() {
                actions.push(act);
            }
            actions
        }

        pub fn update(
            &self,
            compact_speed: &str,
            proxy_on: bool,
            mitm_on: bool,
            _mode: ProxyMode,
            _light: bool,
            show_speed: bool,
        ) {
            if let Some(mtm) = MainThreadMarker::new() {
                if let Some(btn) = self.status_item.button(mtm) {
                    if !self.mono_font_applied.get() {
                        if let Some(font_cls) = AnyClass::get(c"NSFont") {
                            let font: Option<Retained<AnyObject>> = unsafe {
                                msg_send![
                                    font_cls,
                                    monospacedDigitSystemFontOfSize: 11.0_f64,
                                    weight: 0.0_f64
                                ]
                            };
                            if let Some(ref f) = font {
                                unsafe {
                                    let _: () = msg_send![&btn, setFont: &**f];
                                }
                            }
                        }
                        self.mono_font_applied.set(true);
                    }
                    let want_speed = show_speed && proxy_on;
                    let desired_mode = if want_speed { 1u8 } else { 0u8 };
                    if self.last_speed_mode.get() != desired_mode {
                        let target_len: f64 = if want_speed { 132.0 } else { NSVariableStatusItemLength };
                        unsafe {
                            let _: () = msg_send![&*self.status_item, setLength: target_len];
                        }
                        self.last_speed_mode.set(desired_mode);
                    }
                    if self.has_symbol {
                        let desired_state = if mitm_on {
                            2u8
                        } else if proxy_on {
                            1u8
                        } else {
                            0u8
                        };
                        if self.last_symbol_state.get() != desired_state {
                            let sym_name = match desired_state {
                                2 => "antenna.radiowaves.left.and.right",
                                1 => "bolt.shield.fill",
                                _ => "shield",
                            };
                            if let Some(img) = load_sf_symbol(sym_name)
                                .or_else(|| load_sf_symbol("bolt.shield.fill"))
                            {
                                unsafe {
                                    let _: () = msg_send![&btn, setImage: &*img];
                                }
                            }
                            self.last_symbol_state.set(desired_state);
                        }
                        let label = if !want_speed || compact_speed.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", compact_speed)
                        };
                        btn.setTitle(&NSString::from_str(&label));
                    } else if !want_speed || compact_speed.is_empty() {
                        btn.setTitle(&NSString::from_str("◈"));
                    } else {
                        btn.setTitle(&NSString::from_str(&format!("◈ {}", compact_speed)));
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{MenuBarAction, ProxyMode};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::thread::JoinHandle;

    type Bool = i32;
    type Uint = u32;
    type Dword = u32;
    type Atom = u16;
    type Wparam = usize;
    type Lparam = isize;
    type Lresult = isize;
    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hicon = *mut c_void;
    type Hcursor = *mut c_void;
    type Hbrush = *mut c_void;
    type Hmenu = *mut c_void;

    const WM_USER: Uint = 0x0400;
    const WM_TRAYICON: Uint = WM_USER + 1;
    const WM_LBUTTONUP: Uint = 0x0202;
    const WM_LBUTTONDBLCLK: Uint = 0x0203;
    const WM_RBUTTONUP: Uint = 0x0205;
    const WM_CONTEXTMENU: Uint = 0x007B;
    const WM_COMMAND: Uint = 0x0111;
    const WM_CLOSE: Uint = 0x0010;
    const WM_DESTROY: Uint = 0x0002;

    const NIM_ADD: Dword = 0x0000_0000;
    const NIM_MODIFY: Dword = 0x0000_0001;
    const NIM_DELETE: Dword = 0x0000_0002;
    const NIF_MESSAGE: Uint = 0x0000_0001;
    const NIF_ICON: Uint = 0x0000_0002;
    const NIF_TIP: Uint = 0x0000_0004;

    const MF_STRING: Uint = 0x0000_0000;
    const MF_CHECKED: Uint = 0x0000_0008;
    const MF_SEPARATOR: Uint = 0x0000_0800;

    const TPM_RIGHTBUTTON: Uint = 0x0002;
    const TPM_BOTTOMALIGN: Uint = 0x0020;

    const IDI_APPLICATION: *const u16 = 32512usize as *const u16;
    const HWND_MESSAGE: Hwnd = (-3isize) as Hwnd;
    const TRAY_ICON_ID: Uint = 1;

    const CMD_OPEN: usize = 1001;
    const CMD_TOGGLE_PROXY: usize = 1002;
    const CMD_MODE_RULE: usize = 1003;
    const CMD_MODE_GLOBAL: usize = 1004;
    const CMD_MODE_DIRECT: usize = 1005;
    const CMD_TOGGLE_MITM: usize = 1006;
    const CMD_QUIT: usize = 1007;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: Dword,
        h_wnd: Hwnd,
        u_id: Uint,
        u_flags: Uint,
        u_callback_message: Uint,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: Dword,
        dw_state_mask: Dword,
        sz_info: [u16; 256],
        u_timeout_or_version: Uint,
        sz_info_title: [u16; 64],
        dw_info_flags: Dword,
        guid_item: Guid,
        h_balloon_icon: Hicon,
    }

    type WndProc = Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> Lresult>;

    #[repr(C)]
    struct WndClassExW {
        cb_size: Uint,
        style: Uint,
        lpfn_wnd_proc: WndProc,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: Hcursor,
        hbr_background: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: Hicon,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: Uint,
        w_param: Wparam,
        l_param: Lparam,
        time: Dword,
        pt: Point,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> Atom;
        fn CreateWindowExW(
            dw_ex_style: Dword,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: Dword,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: Hwnd,
            h_menu: Hmenu,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> Hwnd;
        fn DestroyWindow(h_wnd: Hwnd) -> Bool;
        fn DefWindowProcW(h_wnd: Hwnd, msg: Uint, w_param: Wparam, l_param: Lparam) -> Lresult;
        fn GetMessageW(lp_msg: *mut Msg, h_wnd: Hwnd, min: Uint, max: Uint) -> Bool;
        fn TranslateMessage(lp_msg: *const Msg) -> Bool;
        fn DispatchMessageW(lp_msg: *const Msg) -> Lresult;
        fn PostQuitMessage(n_exit_code: i32);
        fn PostMessageW(h_wnd: Hwnd, msg: Uint, w_param: Wparam, l_param: Lparam) -> Bool;
        fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(h_menu: Hmenu, u_flags: Uint, u_id_new_item: usize, lp_new_item: *const u16) -> Bool;
        fn TrackPopupMenu(
            h_menu: Hmenu,
            u_flags: Uint,
            x: i32,
            y: i32,
            n_reserved: i32,
            h_wnd: Hwnd,
            prc_rect: *const c_void,
        ) -> Bool;
        fn DestroyMenu(h_menu: Hmenu) -> Bool;
        fn GetCursorPos(lp_point: *mut Point) -> Bool;
        fn SetForegroundWindow(h_wnd: Hwnd) -> Bool;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(dw_message: Dword, lp_data: *const NotifyIconDataW) -> Bool;
    }

    static TX: OnceLock<Mutex<mpsc::Sender<MenuBarAction>>> = OnceLock::new();
    static PROXY_ON: AtomicBool = AtomicBool::new(false);
    static MITM_ON: AtomicBool = AtomicBool::new(false);
    static MODE_CODE: AtomicU8 = AtomicU8::new(0); // 0=Rule, 1=Global, 2=Direct

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn copy_tip(dst: &mut [u16; 128], text: &str) {
        dst.fill(0);
        for (i, ch) in text.encode_utf16().take(127).enumerate() {
            dst[i] = ch;
        }
    }

    fn send_action(action: MenuBarAction) {
        if let Some(m) = TX.get() {
            if let Ok(tx) = m.lock() {
                let _ = tx.send(action);
            }
        }
    }

    fn show_context_menu(hwnd: Hwnd) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let proxy_on = PROXY_ON.load(Ordering::Relaxed);
            let mitm_on = MITM_ON.load(Ordering::Relaxed);
            let mode = MODE_CODE.load(Ordering::Relaxed);

            let open_w = to_wide(crate::i18n::t("打开 NetPrism 主界面"));
            let proxy_w = to_wide(crate::i18n::t("系统代理"));
            let rule_w = to_wide(crate::i18n::t("规则模式 (Rule)"));
            let global_w = to_wide(crate::i18n::t("全局模式 (Global)"));
            let direct_w = to_wide(crate::i18n::t("直连模式 (Direct)"));
            let mitm_w = to_wide(crate::i18n::t("HTTPS 抓包 (MITM)"));
            let quit_w = to_wide(crate::i18n::t("退出 NetPrism"));

            AppendMenuW(menu, MF_STRING, CMD_OPEN, open_w.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(
                menu,
                MF_STRING | if proxy_on { MF_CHECKED } else { 0 },
                CMD_TOGGLE_PROXY,
                proxy_w.as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING | if mitm_on { MF_CHECKED } else { 0 },
                CMD_TOGGLE_MITM,
                mitm_w.as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(
                menu,
                MF_STRING | if mode == 0 { MF_CHECKED } else { 0 },
                CMD_MODE_RULE,
                rule_w.as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING | if mode == 1 { MF_CHECKED } else { 0 },
                CMD_MODE_GLOBAL,
                global_w.as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING | if mode == 2 { MF_CHECKED } else { 0 },
                CMD_MODE_DIRECT,
                direct_w.as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, CMD_QUIT, quit_w.as_ptr());

            let mut pt = Point { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, null());
            PostMessageW(hwnd, 0, 0, 0);
            DestroyMenu(menu);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: Hwnd,
        msg: Uint,
        w_param: Wparam,
        l_param: Lparam,
    ) -> Lresult {
        match msg {
            WM_TRAYICON => {
                let evt = (l_param & 0xffff) as Uint;
                match evt {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => send_action(MenuBarAction::ShowWindow),
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_context_menu(hwnd),
                    _ => {}
                }
                0
            }
            WM_COMMAND => {
                match w_param & 0xffff {
                    CMD_OPEN => send_action(MenuBarAction::ShowWindow),
                    CMD_TOGGLE_PROXY => send_action(MenuBarAction::ToggleProxy),
                    CMD_MODE_RULE => send_action(MenuBarAction::SetMode(ProxyMode::Rule)),
                    CMD_MODE_GLOBAL => send_action(MenuBarAction::SetMode(ProxyMode::Global)),
                    CMD_MODE_DIRECT => send_action(MenuBarAction::SetMode(ProxyMode::Direct)),
                    CMD_TOGGLE_MITM => send_action(MenuBarAction::ToggleMitm),
                    CMD_QUIT => send_action(MenuBarAction::Quit),
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                unsafe { DestroyWindow(hwnd) };
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    }

    pub struct MenuBarController {
        rx: mpsc::Receiver<MenuBarAction>,
        hwnd_raw: std::sync::Arc<AtomicUsize>,
        last_tip: Mutex<String>,
        thread: Option<JoinHandle<()>>,
    }

    impl MenuBarController {
        pub fn init() -> Option<Self> {
            let (tx, rx) = mpsc::channel();
            let _ = TX.set(Mutex::new(tx));
            let hwnd_raw = std::sync::Arc::new(AtomicUsize::new(0));
            let hwnd_out = std::sync::Arc::clone(&hwnd_raw);
            let (ready_tx, ready_rx) = mpsc::channel::<bool>();

            let thread = std::thread::Builder::new()
                .name("netprism-win-tray".into())
                .spawn(move || unsafe {
                    let h_instance = GetModuleHandleW(null());
                    let class_name = to_wide("NetPrismTrayWindow");
                    let wc = WndClassExW {
                        cb_size: size_of::<WndClassExW>() as Uint,
                        style: 0,
                        lpfn_wnd_proc: Some(wnd_proc),
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance,
                        h_icon: LoadIconW(null_mut(), IDI_APPLICATION),
                        h_cursor: null_mut(),
                        hbr_background: null_mut(),
                        lpsz_menu_name: null(),
                        lpsz_class_name: class_name.as_ptr(),
                        h_icon_sm: null_mut(),
                    };
                    let _ = RegisterClassExW(&wc);
                    let title = to_wide("NetPrism");
                    let hwnd = CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        title.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        null_mut(),
                        h_instance,
                        null_mut(),
                    );
                    if hwnd.is_null() {
                        let _ = ready_tx.send(false);
                        return;
                    }
                    let mut nid: NotifyIconDataW = zeroed();
                    nid.cb_size = size_of::<NotifyIconDataW>() as Dword;
                    nid.h_wnd = hwnd;
                    nid.u_id = TRAY_ICON_ID;
                    nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    nid.u_callback_message = WM_TRAYICON;
                    nid.h_icon = LoadIconW(null_mut(), IDI_APPLICATION);
                    copy_tip(&mut nid.sz_tip, crate::i18n::t("NetPrism · 未开启代理"));
                    let _ = Shell_NotifyIconW(NIM_ADD, &nid);

                    hwnd_out.store(hwnd as usize, Ordering::SeqCst);
                    let _ = ready_tx.send(true);

                    let mut msg: Msg = zeroed();
                    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    hwnd_out.store(0, Ordering::SeqCst);
                })
                .ok()?;

            if !ready_rx.recv().unwrap_or(false) {
                let _ = thread.join();
                return None;
            }

            Some(Self {
                rx,
                hwnd_raw,
                last_tip: Mutex::new(String::new()),
                thread: Some(thread),
            })
        }

        pub fn poll(&self) -> Vec<MenuBarAction> {
            let mut actions = Vec::new();
            while let Ok(act) = self.rx.try_recv() {
                actions.push(act);
            }
            actions
        }

        pub fn update(
            &self,
            compact_speed: &str,
            proxy_on: bool,
            mitm_on: bool,
            mode: ProxyMode,
            _light: bool,
            _show_speed: bool,
        ) {
            PROXY_ON.store(proxy_on, Ordering::Relaxed);
            MITM_ON.store(mitm_on, Ordering::Relaxed);
            MODE_CODE.store(
                match mode {
                    ProxyMode::Rule => 0,
                    ProxyMode::Global => 1,
                    ProxyMode::Direct => 2,
                },
                Ordering::Relaxed,
            );

            let mode_s = match mode {
                ProxyMode::Rule => crate::i18n::t("规则"),
                ProxyMode::Global => crate::i18n::t("全局"),
                ProxyMode::Direct => crate::i18n::t("直连"),
            };
            let tip = if !proxy_on {
                crate::i18n::t("NetPrism · 待机").to_string()
            } else if compact_speed.is_empty() {
                crate::i18n::t2("NetPrism · {0}代理{1}", &(mode_s), &(if mitm_on { " + MITM" } else { "" }))
            } else {
                format!(
                    "NetPrism · {}{} · {}",
                    mode_s,
                    if mitm_on { " + MITM" } else { "" },
                    compact_speed
                )
            };

            let should_update = self
                .last_tip
                .lock()
                .map(|mut prev| {
                    if *prev == tip {
                        false
                    } else {
                        *prev = tip.clone();
                        true
                    }
                })
                .unwrap_or(false);
            if !should_update {
                return;
            }

            let raw = self.hwnd_raw.load(Ordering::SeqCst);
            if raw == 0 {
                return;
            }
            unsafe {
                let mut nid: NotifyIconDataW = zeroed();
                nid.cb_size = size_of::<NotifyIconDataW>() as Dword;
                nid.h_wnd = raw as Hwnd;
                nid.u_id = TRAY_ICON_ID;
                nid.u_flags = NIF_TIP;
                copy_tip(&mut nid.sz_tip, &tip);
                let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }
    }

    impl Drop for MenuBarController {
        fn drop(&mut self) {
            let raw = self.hwnd_raw.load(Ordering::SeqCst);
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as Hwnd, WM_CLOSE, 0, 0);
                }
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub {
    use super::{MenuBarAction, ProxyMode};

    pub struct MenuBarController;

    impl MenuBarController {
        pub fn init() -> Option<Self> {
            None
        }

        pub fn poll(&self) -> Vec<MenuBarAction> {
            Vec::new()
        }

        pub fn update(
            &self,
            _compact_speed: &str,
            _proxy_on: bool,
            _mitm_on: bool,
            _mode: ProxyMode,
            _light: bool,
            _show_speed: bool,
        ) {
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::MenuBarController;
#[cfg(target_os = "windows")]
pub use windows::MenuBarController;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use stub::MenuBarController;

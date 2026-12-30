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
        ) {
            if let Some(mtm) = MainThreadMarker::new() {
                if let Some(btn) = self.status_item.button(mtm) {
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
                        let label = if compact_speed.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", compact_speed)
                        };
                        btn.setTitle(&NSString::from_str(&label));
                    } else if compact_speed.is_empty() {
                        btn.setTitle(&NSString::from_str("◈"));
                    } else {
                        btn.setTitle(&NSString::from_str(&format!("◈ {}", compact_speed)));
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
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
        ) {
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::MenuBarController;
#[cfg(not(target_os = "macos"))]
pub use stub::MenuBarController;

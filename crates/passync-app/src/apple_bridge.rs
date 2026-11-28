//! Native macOS Accessibility (`AXUIElement`) + `CGEvent` bridge for Apple Passwords.app.
//!
//! Linked directly in-process via `macos/apple_passwords_bridge.m` so TCC Accessibility
//! permission belongs directly to `passync.app` (zero `osascript`, zero Apple Events
//! `System Events` permission needed, zero blind `delay` sleeps, zero clipboard clobbering).

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AppleImportProgressEvent {
    pub stage: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct UpdateTarget {
    pub host: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct BridgeOutcome {
    pub updated_in_place: usize,
    pub imported_via_csv: bool,
    pub updated_mask: u64,
    pub message: String,
}

#[derive(Debug, Clone)]
pub enum BridgeError {
    NeedAccessibility(String),
    TimeoutLocked(String),
    LaunchFailed(String),
    UiFailed(String),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeError::NeedAccessibility(s)
            | BridgeError::TimeoutLocked(s)
            | BridgeError::LaunchFailed(s)
            | BridgeError::UiFailed(s) => write!(f, "{}", s),
        }
    }
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::{c_char, c_void};

    pub type PassyncProgressCallback =
        extern "C" fn(stage: *const c_char, detail: *const c_char, ctx: *mut c_void);

    #[repr(C)]
    pub struct PassyncUpdateTarget {
        pub host: *const c_char,
        pub username: *const c_char,
        pub password: *const c_char,
    }

    #[repr(C)]
    pub struct PassyncBridgeResult {
        pub code: i32,
        pub updated_in_place: i32,
        pub imported_via_csv: i32,
        pub updated_mask: u64,
        pub message: *mut c_char,
    }

    extern "C" {
        pub fn passync_ax_is_trusted(prompt: bool) -> bool;
        pub fn passync_apply_to_apple_passwords(
            csv_path: *const c_char,
            updates: *const PassyncUpdateTarget,
            updates_len: usize,
            touch_id_timeout_sec: i32,
            progress_cb: Option<PassyncProgressCallback>,
            progress_ctx: *mut c_void,
        ) -> PassyncBridgeResult;
        pub fn passync_export_from_apple_passwords(
            dest_csv_path: *const c_char,
            touch_id_timeout_sec: i32,
            progress_cb: Option<PassyncProgressCallback>,
            progress_ctx: *mut c_void,
        ) -> PassyncBridgeResult;
        pub fn passync_bridge_free_result(res: PassyncBridgeResult);
    }
}

/// Checks whether `passync.app` has macOS Accessibility permission.
/// When `prompt` is `true`, macOS displays its native system prompt if not yet granted.
pub fn is_accessibility_trusted(prompt: bool) -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        ffi::passync_ax_is_trusted(prompt)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = prompt;
        false
    }
}

/// Runs the native event-driven `AXUIElement` bridge against Apple Passwords.app:
/// 1. Checks Accessibility permission.
/// 2. Launches & activates `com.apple.Passwords`.
/// 3. Waits up to `touch_id_timeout_sec` for the user's Touch ID unlock.
/// 4. Updates existing entries in-place (non-destructive, preserving passkeys & notes).
/// 5. Imports `csv_path` via `File -> Import Passwords from File...` if `csv_path` is `Some`.
pub fn apply_to_apple_passwords<F>(
    csv_path: Option<&str>,
    updates: &[UpdateTarget],
    touch_id_timeout_sec: i32,
    mut on_progress: F,
) -> Result<BridgeOutcome, BridgeError>
where
    F: FnMut(AppleImportProgressEvent),
{
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_void, CStr, CString};

        struct CallbackCtx<'a, F: FnMut(AppleImportProgressEvent)> {
            cb: &'a mut F,
        }

        extern "C" fn trampoline<F: FnMut(AppleImportProgressEvent)>(
            stage: *const c_char,
            detail: *const c_char,
            ctx: *mut c_void,
        ) {
            if ctx.is_null() {
                return;
            }
            let wrapper = unsafe { &mut *(ctx as *mut CallbackCtx<F>) };
            let stage_str = if stage.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(stage).to_string_lossy().into_owned() }
            };
            let detail_str = if detail.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(detail).to_string_lossy().into_owned() }
            };
            (wrapper.cb)(AppleImportProgressEvent {
                stage: stage_str,
                detail: detail_str,
            });
        }

        let csv_cstr = csv_path.and_then(|p| CString::new(p).ok());
        let csv_ptr = csv_cstr
            .as_ref()
            .map(|c| c.as_ptr())
            .unwrap_or(std::ptr::null());

        let mut owned_cstrings: Vec<(CString, CString, CString)> =
            Vec::with_capacity(updates.len());
        for u in updates {
            let h = CString::new(u.host.as_str()).unwrap_or_default();
            let usr = CString::new(u.username.as_str()).unwrap_or_default();
            let pw = CString::new(u.password.as_str()).unwrap_or_default();
            owned_cstrings.push((h, usr, pw));
        }

        let ffi_updates: Vec<ffi::PassyncUpdateTarget> = owned_cstrings
            .iter()
            .map(|(h, u, p)| ffi::PassyncUpdateTarget {
                host: h.as_ptr(),
                username: u.as_ptr(),
                password: p.as_ptr(),
            })
            .collect();

        let mut ctx = CallbackCtx {
            cb: &mut on_progress,
        };

        let raw = unsafe {
            ffi::passync_apply_to_apple_passwords(
                csv_ptr,
                if ffi_updates.is_empty() {
                    std::ptr::null()
                } else {
                    ffi_updates.as_ptr()
                },
                ffi_updates.len(),
                touch_id_timeout_sec,
                Some(trampoline::<F>),
                &mut ctx as *mut CallbackCtx<F> as *mut c_void,
            )
        };

        let msg = if raw.message.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(raw.message).to_string_lossy().into_owned() }
        };
        let code = raw.code;
        let updated_in_place = raw.updated_in_place.max(0) as usize;
        let imported_via_csv = raw.imported_via_csv != 0;
        let updated_mask = raw.updated_mask;

        unsafe {
            ffi::passync_bridge_free_result(raw);
        }

        match code {
            0 => Ok(BridgeOutcome {
                updated_in_place,
                imported_via_csv,
                updated_mask,
                message: msg,
            }),
            1 => Err(BridgeError::NeedAccessibility(msg)),
            2 => Err(BridgeError::TimeoutLocked(msg)),
            3 => Err(BridgeError::LaunchFailed(msg)),
            _ => Err(BridgeError::UiFailed(msg)),
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (csv_path, updates, touch_id_timeout_sec, &mut on_progress);
        Err(BridgeError::UiFailed(
            "Apple Passwords bridge is only available on macOS.".to_string(),
        ))
    }
}

/// Drives Apple Passwords.app via native `AXUIElement` to export all passwords directly into
/// `dest_csv_path` on `/Volumes/PassyncRAM` after Touch ID unlock.
pub fn export_from_apple_passwords<F>(
    dest_csv_path: &str,
    touch_id_timeout_sec: i32,
    mut on_progress: F,
) -> Result<BridgeOutcome, BridgeError>
where
    F: FnMut(AppleImportProgressEvent),
{
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_void, CStr, CString};

        struct CallbackCtx<'a, F: FnMut(AppleImportProgressEvent)> {
            cb: &'a mut F,
        }

        extern "C" fn trampoline<F: FnMut(AppleImportProgressEvent)>(
            stage: *const c_char,
            detail: *const c_char,
            ctx: *mut c_void,
        ) {
            if ctx.is_null() {
                return;
            }
            let wrapper = unsafe { &mut *(ctx as *mut CallbackCtx<F>) };
            let stage_str = if stage.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(stage).to_string_lossy().into_owned() }
            };
            let detail_str = if detail.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(detail).to_string_lossy().into_owned() }
            };
            (wrapper.cb)(AppleImportProgressEvent {
                stage: stage_str,
                detail: detail_str,
            });
        }

        let dest_cstr = CString::new(dest_csv_path)
            .map_err(|e| BridgeError::UiFailed(format!("Invalid destination path: {}", e)))?;
        let mut ctx = CallbackCtx {
            cb: &mut on_progress,
        };

        let raw = unsafe {
            ffi::passync_export_from_apple_passwords(
                dest_cstr.as_ptr(),
                touch_id_timeout_sec,
                Some(trampoline::<F>),
                &mut ctx as *mut CallbackCtx<F> as *mut c_void,
            )
        };

        let msg = if raw.message.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(raw.message).to_string_lossy().into_owned() }
        };
        let code = raw.code;
        unsafe {
            ffi::passync_bridge_free_result(raw);
        }

        match code {
            0 => Ok(BridgeOutcome {
                updated_in_place: 0,
                imported_via_csv: false,
                updated_mask: 0,
                message: msg,
            }),
            1 => Err(BridgeError::NeedAccessibility(msg)),
            2 => Err(BridgeError::TimeoutLocked(msg)),
            3 => Err(BridgeError::LaunchFailed(msg)),
            _ => Err(BridgeError::UiFailed(msg)),
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (dest_csv_path, touch_id_timeout_sec, &mut on_progress);
        Err(BridgeError::UiFailed(
            "Apple Passwords export bridge is only available on macOS.".to_string(),
        ))
    }
}

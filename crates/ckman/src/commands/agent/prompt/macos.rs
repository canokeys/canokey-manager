//! Local Core Foundation dialogs. Keep the field value out of argv, pipes
//! and Rust strings. The caller owns and wipes the fixed-size PIN buffer.
use super::{Approval, CliResult, ConnectionMedium, Pin};
use core_foundation::{array::CFArray, base::TCFType, dictionary::CFDictionary, string::CFString};
use core_foundation_sys::{
    base::{CFRange, CFRelease},
    string::{kCFStringEncodingUTF8, CFStringGetBytes, CFStringGetLength},
    user_notification::*,
};
use std::time::Duration;

pub struct Dialog(CFUserNotificationRef);

impl Drop for Dialog {
    fn drop(&mut self) {
        // SAFETY: this object owns the Create reference until this drop.
        unsafe {
            CFUserNotificationCancel(self.0);
            CFRelease(self.0.cast());
        }
    }
}

impl Dialog {
    fn new(title: &str, message: &str, seconds: f64, approval: bool, pin: bool) -> CliResult<Self> {
        let mut error = 0;
        // SAFETY: all keys are system CFString constants. The dictionary
        // retains its values through Create. No raw reference escapes on error.
        let handle = unsafe {
            let key = |k| CFString::wrap_under_get_rule(k);
            let text = |s: &str| CFString::new(s).as_CFType();
            let mut entries = vec![
                (key(kCFUserNotificationAlertHeaderKey), text(title)),
                (key(kCFUserNotificationAlertMessageKey), text(message)),
                (
                    key(kCFUserNotificationDefaultButtonTitleKey),
                    text(if approval { "Allow" } else { "Cancel" }),
                ),
            ];
            if approval {
                entries.push((
                    key(kCFUserNotificationAlternateButtonTitleKey),
                    text("Cancel"),
                ));
            }
            let mut flags = kCFUserNotificationNoteAlertLevel;
            if pin {
                flags |= CFUserNotificationSecureTextField(0);
                entries.push((
                    key(kCFUserNotificationTextFieldTitlesKey),
                    CFArray::from_CFTypes(&[CFString::new("PIV PIN")]).as_CFType(),
                ));
            }
            let info = CFDictionary::from_CFType_pairs(&entries);
            CFUserNotificationCreate(
                std::ptr::null(),
                seconds,
                flags,
                &mut error,
                info.as_concrete_TypeRef(),
            )
        };
        if handle.is_null() {
            return Err(format!("cannot open macOS prompt ({error})").into());
        }
        Ok(Self(handle))
    }

    fn response(&self, delay: Duration) -> CliResult<Option<usize>> {
        let mut flags = kCFUserNotificationCancelResponse;
        // SAFETY: the notification is live and flags is writable. A zero
        // timeout would block indefinitely, including on client disconnect.
        let status = unsafe {
            CFUserNotificationReceiveResponse(self.0, delay.as_secs_f64().max(0.001), &mut flags)
        };
        const MACH_RCV_TIMED_OUT: i32 = 0x10004003;
        match status {
            0 => Ok(Some(flags & 3)),
            MACH_RCV_TIMED_OUT => Ok(None),
            _ => Err(format!("macOS prompt failed ({status})").into()),
        }
    }

    fn pin(&self, answer: &mut [u8]) -> CliResult<Pin> {
        // SAFETY: the borrowed field remains valid until the dialog drops.
        // CFStringGetBytes is bounded by the capacity of the caller's slice.
        unsafe {
            let field = CFUserNotificationGetResponseValue(
                self.0,
                kCFUserNotificationTextFieldValuesKey,
                0,
            );
            if field.is_null() {
                return Err("missing PIV PIN".into());
            }
            let length = CFStringGetLength(field);
            let mut used = 0;
            let copied = CFStringGetBytes(
                field,
                CFRange {
                    location: 0,
                    length,
                },
                kCFStringEncodingUTF8,
                0,
                0,
                answer.as_mut_ptr(),
                answer.len() as isize,
                &mut used,
            );
            if copied != length
                || !(1..=8).contains(&used)
                || answer[..used as usize].iter().any(u8::is_ascii_control)
            {
                return Err("invalid PIV PIN".into());
            }
            Pin::from_bytes(&answer[..used as usize]).map_err(|_| "invalid PIV PIN length".into())
        }
    }

    pub fn waiting(timeout: Duration, medium: ConnectionMedium) -> CliResult<Self> {
        let (title, message) = match medium {
            ConnectionMedium::Nfc => (
                "Tap Your CanoKey",
                "Place your CanoKey on the NFC reader and keep it there until signing is complete.",
            ),
            ConnectionMedium::Usb => (
                "Connect Your CanoKey",
                "Plug in your CanoKey and leave it connected until signing is complete.",
            ),
            _ => (
                "Connect Your CanoKey",
                "Plug in your CanoKey or place it on the NFC reader until signing is complete.",
            ),
        };
        Self::new(title, message, timeout.as_secs_f64(), false, false)
    }

    pub fn wait(&self, delay: Duration) -> CliResult<()> {
        if self.response(delay)?.is_some() {
            return Err("card wait cancelled".into());
        }
        Ok(())
    }
}

pub fn approve(
    approval: &Approval,
    answer: &mut [u8],
    check: &dyn Fn() -> CliResult<()>,
) -> CliResult<Option<Pin>> {
    let dialog = Dialog::new(approval.title, &approval.message, 90.0, true, approval.pin)?;
    loop {
        check()?;
        match dialog.response(Duration::from_millis(150))? {
            None => continue,
            Some(code) if code == kCFUserNotificationDefaultResponse && approval.pin => {
                return dialog.pin(answer).map(Some)
            }
            Some(code) if code == kCFUserNotificationDefaultResponse => return Ok(None),
            _ => return Err("signature declined".into()),
        }
    }
}

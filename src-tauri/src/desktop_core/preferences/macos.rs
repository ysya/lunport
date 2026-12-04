use super::{Fixture, Page, MAX_RESULT};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, CStr, CString};
use std::path::Path;

unsafe extern "C" {
    fn lunport_read_wk_preferences(
        url: *const c_char,
        document: *const c_char,
        script: *const c_char,
        bundle_id: *const c_char,
        fixture_id: *const u8,
        output: *mut c_char,
        capacity: usize,
    ) -> c_int;
    fn lunport_clean_wk_preferences_fixture(fixture_id: *const u8) -> c_int;
}

fn fixture_id(directory: &Path) -> [u8; 16] {
    let hash = Sha256::digest(directory.as_os_str().as_encoded_bytes());
    hash[..16].try_into().unwrap()
}

pub(super) fn clean_fixture(directory: &Path) -> Result<(), String> {
    // SAFETY: the identifier stays in scope for the duration of the synchronous helper.
    if unsafe { lunport_clean_wk_preferences_fixture(fixture_id(directory).as_ptr()) } == 0 {
        Ok(())
    } else {
        Err(
            "Could not remove the isolated WKWebView fixture (macOS 14 or newer is required)."
                .into(),
        )
    }
}

pub(super) fn read(page: Page<'_>, fixture: Option<Fixture<'_>>) -> Result<Option<String>, String> {
    let bundle_id = CString::new(crate::identity::current().app_id).unwrap();
    let url = CString::new(page.url.as_str()).unwrap();
    let document = page.document.map(|value| CString::new(value).unwrap());
    let script = CString::new(page.script).unwrap();
    let fixture_id = fixture.map(|value| fixture_id(value.directory));
    let mut output = [0 as c_char; MAX_RESULT + 1];
    // SAFETY: inputs and output remain alive until the synchronous helper returns. The helper
    // only reports success after storing a NUL-terminated result within the supplied buffer.
    let status = unsafe {
        lunport_read_wk_preferences(
            url.as_ptr(),
            document
                .as_ref()
                .map_or(std::ptr::null(), |value| value.as_ptr()),
            script.as_ptr(),
            bundle_id.as_ptr(),
            fixture_id
                .as_ref()
                .map_or(std::ptr::null(), |id| id.as_ptr()),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    match status {
        0 => unsafe { CStr::from_ptr(output.as_ptr()) }
            .to_str()
            .map(|value| Some(value.into()))
            .map_err(|_| "Invalid WKWebView preferences result.".into()),
        2 => Err("The WebView reader is running under a different bundle identity.".into()),
        3 => Err("The isolated persistent WebView fixture requires macOS 14 or newer.".into()),
        _ => Err("Could not read preferences from WKWebView.".into()),
    }
}

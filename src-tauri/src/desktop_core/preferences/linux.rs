use super::{has_store, Fixture, Page, MAX_RESULT};
use std::ffi::{c_char, c_int, CStr, CString};
use std::os::unix::ffi::OsStrExt;

// WebKitGTK's older and unified storage directories under base-data-directory.
const STORE_PATHS: &[&str] = &["localstorage", "storage"];

unsafe extern "C" {
    fn lunport_read_gtk_preferences(
        directory: *const c_char,
        url: *const c_char,
        document: *const c_char,
        script: *const c_char,
        output: *mut c_char,
        capacity: usize,
    ) -> c_int;
}

pub(super) fn read(page: Page<'_>, fixture: Option<Fixture<'_>>) -> Result<Option<String>, String> {
    let directory = match fixture {
        Some(fixture) => fixture.directory.to_path_buf(),
        None => {
            let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
            if !has_store(&root, STORE_PATHS)? {
                return Ok(None);
            }
            root
        }
    };
    let directory = CString::new(directory.as_os_str().as_bytes())
        .map_err(|_| "Invalid Linux WebView profile directory.")?;
    let url = CString::new(page.url.as_str()).unwrap();
    let document = page.document.map(|value| CString::new(value).unwrap());
    let script = CString::new(page.script).unwrap();
    let mut output = [0 as c_char; MAX_RESULT + 1];
    // SAFETY: inputs and output remain alive until the synchronous helper returns. The helper
    // only reports success after storing a NUL-terminated result within the supplied buffer.
    match unsafe {
        lunport_read_gtk_preferences(
            directory.as_ptr(),
            url.as_ptr(),
            document
                .as_ref()
                .map_or(std::ptr::null(), |value| value.as_ptr()),
            script.as_ptr(),
            output.as_mut_ptr(),
            output.len(),
        )
    } {
        0 => unsafe { CStr::from_ptr(output.as_ptr()) }
            .to_str()
            .map(|value| Some(value.into()))
            .map_err(|_| "Invalid WebKitGTK preferences result.".into()),
        2 => Err("WebKitGTK is required to read the earlier preferences.".into()),
        _ => Err("Could not read preferences from WebKitGTK.".into()),
    }
}

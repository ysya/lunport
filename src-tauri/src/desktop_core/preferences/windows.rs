use super::{has_store, Fixture, Page};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::mpsc;
use webview2_com::{
    take_pwstr, wait_with_pump, CoTaskMemPWSTR, CreateCoreWebView2ControllerCompletedHandler,
    CreateCoreWebView2EnvironmentCompletedHandler, ExecuteScriptCompletedHandler,
    Microsoft::Web::WebView2::Win32::*, NavigationCompletedEventHandler,
    NavigationStartingEventHandler, WebResourceRequestedEventHandler,
};
use windows::{
    core::{w, Error, Interface, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::{E_FAIL, HWND},
        System::Com::{
            CoInitializeEx, CoUninitialize, IStream, StructuredStorage::CreateStreamOnHGlobal,
            COINIT_APARTMENTTHREADED, STREAM_SEEK_SET,
        },
        UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WS_POPUP},
    },
};
use windows_sys::Win32::{
    Foundation::{WAIT_FAILED, WAIT_OBJECT_0},
    System::Threading::{OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE},
};

pub(super) fn read(page: Page<'_>, fixture: Option<Fixture<'_>>) -> Result<Option<String>, String> {
    let wait_for_exit = fixture.as_ref().is_some_and(|fixture| fixture.write);
    let directory = match fixture {
        Some(fixture) => fixture.directory.to_path_buf(),
        None => {
            let root = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
            if !has_store(&root, &["EBWebView"])? {
                return Ok(None);
            }
            root
        }
    };
    run_webview(page, &directory, wait_for_exit)
        .map(Some)
        .map_err(|error| {
            format!("Could not read preferences from Microsoft Edge WebView2. {error}")
        })
}

struct Apartment;

impl Apartment {
    fn new() -> windows::core::Result<Self> {
        // SAFETY: the disposable process constructs and releases all WebView2 objects
        // on its main thread, which drives the native message queue.
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: called on the same thread after successful COM initialization.
        unsafe { CoUninitialize() };
    }
}

struct HiddenWindow(HWND);

impl HiddenWindow {
    fn new() -> windows::core::Result<Self> {
        // SAFETY: STATIC is a standard window class. WS_POPUP without WS_VISIBLE
        // creates a hidden top-level parent for the controller.
        unsafe {
            CreateWindowExW(
                Default::default(),
                w!("STATIC"),
                PCWSTR::null(),
                WS_POPUP,
                0,
                0,
                64,
                64,
                None,
                None,
                None,
                None,
            )
            .map(Self)
        }
    }
}

impl Drop for HiddenWindow {
    fn drop(&mut self) {
        // SAFETY: called on its creating thread when the WebView is closed.
        let _ = unsafe { DestroyWindow(self.0) };
    }
}

fn run_webview(
    page: Page<'_>,
    directory: &Path,
    wait_for_exit: bool,
) -> webview2_com::Result<String> {
    let apartment = Apartment::new()?;
    let window = HiddenWindow::new()?;

    let (tx, rx) = mpsc::channel();
    // SAFETY: all COM calls and callbacks are confined to the initialized UI thread.
    unsafe {
        CreateCoreWebView2EnvironmentWithOptions(
            PCWSTR::null(),
            &HSTRING::from(directory.as_os_str()),
            None::<&ICoreWebView2EnvironmentOptions>,
            &CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
                move |status, environment| {
                    let _ = tx.send(status.and_then(|()| environment.ok_or_else(failed)));
                    Ok(())
                },
            )),
        )?;
    }
    let environment = wait_with_pump(rx)??;
    if !using_expected_profile(&environment, directory)? {
        return Err(failed().into());
    }
    let (tx, rx) = mpsc::channel();
    // SAFETY: the hidden parent survives until after the controller is shut down.
    unsafe {
        environment.CreateCoreWebView2Controller(
            window.0,
            &CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
                move |status, controller| {
                    let _ = tx.send(status.and_then(|()| controller.ok_or_else(failed)));
                    Ok(())
                },
            )),
        )?;
    }
    let controller = wait_with_pump(rx)??;
    let result = evaluate(&environment, &controller, page);
    let browser = (wait_for_exit && result.is_ok())
        .then(|| browser_process(&controller))
        .transpose();
    // SAFETY: the controller was created on this thread and its parent is still alive.
    unsafe { controller.Close()? };
    drop(controller);
    drop(environment);
    drop(window);
    drop(apartment);
    if let Some(browser) = browser? {
        // The next fixture process reloads settings from disk after the writer's
        // browser exits. The fixture watchdog bounds startup and this shutdown wait together.
        // SAFETY: our process handle stays open throughout the wait.
        match unsafe { WaitForSingleObject(browser.as_raw_handle(), INFINITE) } {
            WAIT_OBJECT_0 => {}
            WAIT_FAILED => return Err(Error::from_win32().into()),
            _ => {
                return Err(webview2_com::Error::CallbackError(
                    "Unexpected result waiting for the isolated WebView2 browser to exit.".into(),
                ));
            }
        }
    }
    result
}

fn browser_process(controller: &ICoreWebView2Controller) -> windows::core::Result<OwnedHandle> {
    let mut pid = 0;
    // SAFETY: the controller is live on this thread, and OpenProcess returns a new
    // handle belonging to this process. Only request permission to wait for it.
    unsafe {
        controller.CoreWebView2()?.BrowserProcessId(&mut pid)?;
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return Err(Error::from_win32());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// Policy and environment variables can redirect the user data folder. Verify the effective
/// path before opening a controller, especially before a fixture writes its synthetic values.
fn using_expected_profile(
    environment: &ICoreWebView2Environment,
    expected: &Path,
) -> windows::core::Result<bool> {
    let environment = environment.cast::<ICoreWebView2Environment7>()?;
    let mut path = PWSTR::null();
    // SAFETY: WebView2 returns a NUL-terminated COM-allocated path. Keep the
    // ownership wrapper alive while reading the UTF-16 path.
    let actual = unsafe {
        environment.UserDataFolder(&mut path)?;
        if path.is_null() {
            return Err(failed());
        }
        let owner = CoTaskMemPWSTR::from(path);
        OsString::from_wide(owner.as_ref().as_pcwstr().as_wide())
    };
    let actual = std::fs::canonicalize(actual).map_err(|_| failed())?;
    let expected = expected.canonicalize().map_err(|_| failed())?;
    Ok(actual == expected)
}

fn evaluate(
    environment: &ICoreWebView2Environment,
    controller: &ICoreWebView2Controller,
    page: Page<'_>,
) -> webview2_com::Result<String> {
    let expected = page.url.as_str().to_owned();
    let (tx, rx) = mpsc::channel();
    // SAFETY: the handlers access only live COM interfaces on their creating thread;
    // WebView2 owns a reference to each registered handler until the controller closes.
    unsafe {
        controller.SetIsVisible(false)?;
        let view = controller.CoreWebView2()?;
        let settings = view.Settings()?;
        settings.SetIsWebMessageEnabled(false)?;
        settings.SetAreHostObjectsAllowed(false)?;
        settings.SetAreDefaultScriptDialogsEnabled(false)?;

        let mut token = 0;
        let expected_navigation = expected.clone();
        view.add_NavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(move |_, args| {
                let args = args.ok_or_else(failed)?;
                let mut uri = PWSTR::null();
                args.Uri(&mut uri)?;
                args.SetCancel(take_pwstr(uri) != expected_navigation)
            })),
            &mut token,
        )?;

        if let Ok(view) = view.cast::<ICoreWebView2_22>() {
            view.AddWebResourceRequestedFilterWithRequestSourceKinds(
                w!("*"),
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            )?;
        } else {
            view.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?;
        }
        let response_environment = environment.clone();
        let expected_request = expected.clone();
        let document = page.document.map(str::to_owned);
        view.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
                let args = args.ok_or_else(failed)?;
                let mut uri = PWSTR::null();
                args.Request()?.Uri(&mut uri)?;
                let response = if take_pwstr(uri) == expected_request {
                    let Some(document) = document.as_deref() else {
                        // The development page is served only by our loopback listener.
                        return Ok(());
                    };
                    let stream = CreateStreamOnHGlobal(Default::default(), true)?;
                    stream
                        .Write(document.as_ptr().cast(), document.len() as u32, None)
                        .ok()?;
                    stream.Seek(0, STREAM_SEEK_SET, None)?;
                    response_environment.CreateWebResourceResponse(
                        &stream,
                        200,
                        w!("OK"),
                        w!("Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\n"),
                    )?
                } else {
                    response_environment.CreateWebResourceResponse(
                        None::<&IStream>,
                        404,
                        w!("Not Found"),
                        w!("Cache-Control: no-store\r\n"),
                    )?
                };
                args.SetResponse(&response)
            })),
            &mut token,
        )?;

        let script = HSTRING::from(page.script);
        view.add_NavigationCompleted(
            &NavigationCompletedEventHandler::create(Box::new(move |view, args| {
                let status = (|| {
                    let view = view.ok_or_else(failed)?;
                    let mut succeeded = Default::default();
                    args.ok_or_else(failed)?.IsSuccess(&mut succeeded)?;
                    let mut uri = PWSTR::null();
                    view.Source(&mut uri)?;
                    if !succeeded.as_bool() || take_pwstr(uri) != expected {
                        return Err(failed());
                    }

                    let result_tx = tx.clone();
                    view.ExecuteScript(
                        &script,
                        &ExecuteScriptCompletedHandler::create(Box::new(move |status, raw| {
                            let result = status.and_then(|()| {
                                serde_json::from_str::<String>(&raw).map_err(|_| failed())
                            });
                            let _ = result_tx.send(result);
                            Ok(())
                        })),
                    )
                })();
                if let Err(error) = status {
                    let _ = tx.send(Err(error));
                }
                Ok(())
            })),
            &mut token,
        )?;
        view.Navigate(&HSTRING::from(page.url.as_str()))?;
        Ok(wait_with_pump(rx)??)
    }
}

fn failed() -> Error {
    Error::from(E_FAIL)
}

//! 發出請求的程式:從連上 agent 的程序往上找父程序。只是推測:同一使用者的程式可以偽造,所以只用來分組記住核准
//! 與顯示,不當成安全保證。完整的命令列不保存。

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    /// 執行檔的實際路徑(macOS 的 `proc_pidpath`,Linux 的 `/proc/<pid>/exe`,Windows 的 `QueryFullProcessImageNameW`)。
    pub path: Option<String>,
    /// argv 裡規則用得到的部分(`needed_args`):`argv[0]`,直譯器再多留到腳本或內嵌程式碼的選項為止;完整的命令列不保存。Windows 不取。
    pub argv: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// 顯示用的名稱,由外到內(最外層的 App 在前,連上 agent 的程序在後)。
    pub chain: Vec<String>,
    /// 記住核准用:`<App 的路徑>|<程式的路徑>[ + <腳本>]`。
    pub identity: String,
}

const SKIP: &[&str] = &[
    "ssh", "ssh-keygen", "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "pwsh", "powershell", "cmd", "login", "env", "sudo",
];
const SYSTEM: &[&str] = &["launchd", "init", "systemd", "explorer", "services", "wininit", "svchost", "system"];
const INTERPRETERS: &[&str] = &["node", "python", "python3", "ruby", "perl", "bun", "deno"];
/// 直譯器執行的東西內嵌程式碼的選項。`-p`(node 印出結果)與 `-E`(perl)也是;程式碼本身不保存。
const INLINE_FLAGS: &[&str] = &["-c", "-e", "-E", "-p", "--eval", "--print"];

/// 路徑的檔名(`/` 與 `\` 都當分隔),去掉 `.exe`(大小寫都算,Windows 的檔名不分大小寫)。
fn file_name(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    // 檔名可以有多位元組的字:切之前先確認那個位置是字元的邊界。
    match name.len().checked_sub(4) {
        Some(cut) if name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".exe") => &name[..cut],
        _ => name,
    }
}

/// `…/<X>.app/Contents/MacOS/<exe>` → `X`(bundle 的主程式);其他(bundle 裡的其他執行檔)→ None。
fn bundle_name(path: &str) -> Option<&str> {
    let parts: Vec<&str> = path.split('/').collect();
    let n = parts.len();
    (n >= 4 && parts[n - 2] == "MacOS" && parts[n - 3] == "Contents" && parts[n - 4].ends_with(".app"))
        .then(|| parts[n - 4].trim_end_matches(".app"))
}

fn base_lower(p: &ProcInfo) -> Option<String> {
    p.path.as_deref().map(|path| file_name(path).to_ascii_lowercase())
}

fn is_system(p: &ProcInfo) -> bool {
    p.pid <= 1 || base_lower(p).is_some_and(|b| SYSTEM.contains(&b.as_str()))
}

/// 跳過的程序:名稱在 SKIP 清單裡,或是 login shell(`argv[0]` 開頭是 `-`,例如 `-zsh`、`-xonsh`;檔名本身不會有 `-`)。
fn is_skipped(p: &ProcInfo) -> bool {
    base_lower(p).is_some_and(|b| SKIP.contains(&b.as_str())) || p.argv.first().is_some_and(|a| a.starts_with('-'))
}

fn is_interpreter(base: &str) -> bool {
    INTERPRETERS.contains(&base) || base.starts_with("python3.")
}

/// 直譯器執行的是什麼:第一個非選項引數之前先遇到內嵌程式碼的選項 → `<inline>`;否則第一個非選項引數(腳本)。
fn interpreted(argv: &[String]) -> Option<String> {
    for arg in argv.iter().skip(1) {
        if INLINE_FLAGS.contains(&arg.as_str()) {
            return Some("<inline>".to_string());
        }
        if !arg.starts_with('-') {
            return Some(arg.clone());
        }
    }
    None
}

/// 只留下規則用得到的引數:每個程序留 `argv[0]`(看是不是 login shell);直譯器再留到第一個內嵌程式碼的選項或第一個非選項引數(腳本)為止,
/// 之後的不留。完整的命令列可能含祕密。
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn needed_args(path: Option<&str>, argv: Vec<String>) -> Vec<String> {
    let interpreter = path.is_some_and(|p| is_interpreter(&file_name(p).to_ascii_lowercase()));
    let mut kept = Vec::new();
    for (i, arg) in argv.into_iter().enumerate() {
        let last = (i == 0 && !interpreter) || (i > 0 && (INLINE_FLAGS.contains(&arg.as_str()) || !arg.starts_with('-')));
        kept.push(arg);
        if last {
            break;
        }
    }
    kept
}

fn display(p: &ProcInfo) -> String {
    let path = p.path.as_deref().unwrap_or("?");
    bundle_name(path).map(str::to_string).unwrap_or_else(|| file_name(path).to_string())
}

/// 由程序鏈(`chain[0]` 是連上 agent 的程序,往後是父程序)算出名稱鏈與識別值;認不出來 → None。
pub fn identify(chain: &[ProcInfo]) -> Option<Program> {
    let useful: Vec<&ProcInfo> = chain.iter().take_while(|p| !is_system(p)).filter(|p| p.path.is_some()).collect();
    let program = useful.iter().find(|p| !is_skipped(p))?;
    let app = useful
        .iter()
        .rev()
        .find(|p| p.path.as_deref().and_then(bundle_name).is_some())
        .or_else(|| useful.last())?;
    let program_path = program.path.clone()?;
    let base = file_name(&program_path).to_ascii_lowercase();
    let program_id = match is_interpreter(&base).then(|| interpreted(&program.argv)).flatten() {
        Some(what) => format!("{program_path} + {what}"),
        None => program_path.clone(),
    };
    Some(Program {
        chain: useful.iter().rev().map(|p| display(p)).collect(),
        identity: format!("{}|{}", app.path.clone()?, program_id),
    })
}

/// 從 `pid` 往上找父程序(最多 64 層)。讀不到的程序(已經結束,或沒有權限讀)→ 鏈到那裡為止;一開始就讀不到 → 空的。
/// 到 PID 1、父程序是自己、或父程序已經在鏈裡(Windows 不會重新指定父程序,舊的 PID 可能繞回來)也停。
pub fn process_chain(pid: u32) -> Vec<ProcInfo> {
    walk(pid, proc_info)
}

/// `process_chain` 的走法;讀一個程序的函式由呼叫端給(測試用假的)。
fn walk(pid: u32, mut read: impl FnMut(u32) -> Option<ProcInfo>) -> Vec<ProcInfo> {
    let mut out: Vec<ProcInfo> = Vec::new();
    let mut current = pid;
    while out.len() < 64 {
        let Some(info) = read(current) else { break };
        let parent = info.ppid;
        out.push(info);
        if current <= 1 || out.iter().any(|p| p.pid == parent) {
            break;
        }
        current = parent;
    }
    out
}

/// `proc_pidinfo(PROC_PIDT_SHORTBSDINFO)` 的結果(`<sys/proc_info.h>` 的 `struct proc_bsdshortinfo`;鎖定的 libc 0.2.186 還沒有它)。
/// 不用 `PROC_PIDTBSDINFO`:它讀 root 擁有的程序(終端機分頁底下的 `/usr/bin/login`)會 EPERM,鏈就斷在那裡;短版一般使用者都讀得到。
#[cfg(target_os = "macos")]
#[repr(C)]
struct ShortBsdInfo {
    pid: u32,
    ppid: u32,
    pgid: u32,
    status: u32,
    comm: [u8; 16],
    flags: u32,
    uid: u32,
    gid: u32,
    ruid: u32,
    rgid: u32,
    svuid: u32,
    svgid: u32,
    rfu: u32,
}

#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<ShortBsdInfo>() == 64);

#[cfg(target_os = "macos")]
const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;

#[cfg(target_os = "macos")]
pub(crate) fn image_of(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let pid = i32::try_from(pid).ok()?;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is writable for the length passed to proc_pidpath.
    let length = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if length <= 0 { return None }
    buf.truncate(length as usize);
    Some(std::ffi::OsString::from_vec(buf).into())
}

#[cfg(target_os = "macos")]
fn proc_info(pid: u32) -> Option<ProcInfo> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: `ShortBsdInfo` is plain old data; `proc_pidinfo` fills at most `size` bytes.
    let info = unsafe {
        let mut info = std::mem::zeroed::<ShortBsdInfo>();
        let size = std::mem::size_of::<ShortBsdInfo>() as libc::c_int;
        let n = libc::proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size);
        (n == size).then_some(info)?
    };
    let path = image_of(pid as u32).map(|p| p.to_string_lossy().into_owned());
    let argv = needed_args(path.as_deref(), macos_argv(pid).unwrap_or_default());
    Some(ProcInfo { pid: pid as u32, ppid: info.ppid, path, argv })
}

/// `KERN_PROCARGS2` 的內容(格式見 `parse_procargs2`)。
#[cfg(target_os = "macos")]
fn macos_argv(pid: i32) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    // SAFETY: sysctl with a null buffer only reports the size; the second call fills at most `size` bytes.
    unsafe {
        if libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) != 0 {
            return None;
        }
    }
    let mut buf = vec![0u8; size];
    unsafe {
        if libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut libc::c_void, &mut size, std::ptr::null_mut(), 0) != 0 {
            return None;
        }
    }
    buf.truncate(size);
    parse_procargs2(&buf)
}

/// `KERN_PROCARGS2` 的內容:`int argc`、執行時給的路徑與 NUL 填充、`argv[0..argc]`、環境變數。`argc` 比緩衝區裡真正有的多時
/// (資料壞了)讀到緩衝區用完就停,不會為了很大的 `argc` 配置大量空字串。
#[cfg(any(target_os = "macos", test))]
fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(0..4)?.try_into().ok()?);
    let mut rest = &buf[4..];
    let nul = rest.iter().position(|&b| b == 0)?;
    rest = &rest[nul..];
    while rest.first() == Some(&0) {
        rest = &rest[1..];
    }
    let mut argv = Vec::new();
    for _ in 0..argc.max(0) {
        if rest.is_empty() {
            break;
        }
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        argv.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        rest = &rest[(end + 1).min(rest.len())..];
    }
    Some(argv)
}

/// Linux:執行中的檔案被換掉(例如套件更新)之後,`/proc/<pid>/exe` 讀到「<原路徑> (deleted)」。
#[cfg(any(target_os = "linux", test))]
fn without_deleted_suffix(path: String) -> String {
    match path.strip_suffix(" (deleted)") {
        Some(original) => original.to_string(),
        None => path,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn image_of(pid: u32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "linux")]
fn proc_info(pid: u32) -> Option<ProcInfo> {
    // `comm` 最長 15 個位元組,可能剛好斷在多位元組字的中間:讀位元組再寬鬆地轉成字串(`read_to_string` 會失敗,程序就被當成不存在)。
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    // `pid (comm) state ppid …`:comm 可能含空白與括號,從最後一個 `)` 之後讀。
    let after = &stat[stat.rfind(')')? + 1..];
    let ppid = after.split_whitespace().nth(1)?.parse().ok()?;
    let path = image_of(pid).map(|p| without_deleted_suffix(p.display().to_string()));
    let args: Vec<String> = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| bytes.split(|&b| b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
        .unwrap_or_default();
    let argv = needed_args(path.as_deref(), args);
    Some(ProcInfo { pid, ppid, path, argv })
}

#[cfg(windows)]
pub(crate) fn image_of(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: the handle is checked and closed; the buffer length is passed in and updated by the call.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            None
        } else {
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            (ok != 0).then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
        }
    }
}

#[cfg(windows)]
fn proc_info(pid: u32) -> Option<ProcInfo> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    // SAFETY: standard Toolhelp iteration; `dwSize` is set before the first call; every handle is closed.
    let ppid = unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            if entry.th32ProcessID == pid {
                found = Some(entry.th32ParentProcessID);
                break;
            }
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        found?
    };
    let path = image_of(pid).map(|p| p.to_string_lossy().into_owned());
    Some(ProcInfo { pid, ppid, path, argv: Vec::new() })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) fn image_of(_pid: u32) -> Option<std::path::PathBuf> { None }

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn proc_info(_pid: u32) -> Option<ProcInfo> {
    None
}

/// A shell a person types commands into, known by its pid and when it started: a later process that gets the pid is another shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shell {
    pub pid: u32,
    pub started: u64,
}

/// When the process `pid` started, as a number that stays the same for one process and differs for a later one with the same pid.
/// `None` for a process that is gone or cannot be read.
#[cfg(target_os = "macos")]
pub(crate) fn started_at(pid: u32) -> Option<u64> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: `proc_bsdinfo` is plain old data; `proc_pidinfo` fills at most `size` bytes.
    let info = unsafe {
        let mut info = std::mem::zeroed::<libc::proc_bsdinfo>();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size);
        (n == size).then_some(info)?
    };
    Some(info.pbi_start_tvsec.wrapping_mul(1_000_000).wrapping_add(info.pbi_start_tvusec))
}

#[cfg(target_os = "linux")]
pub(crate) fn started_at(pid: u32) -> Option<u64> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    // After `pid (comm)` come the state, the parent and so on; the start, in clock ticks since boot, is the twentieth of them.
    stat[stat.rfind(')')? + 1..].split_whitespace().nth(19)?.parse().ok()
}

#[cfg(windows)]
pub(crate) fn started_at(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: the handle is checked and closed; the four times are plain old data the call fills.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let (mut created, mut exited, mut kernel, mut user) = std::mem::zeroed::<(FILETIME, FILETIME, FILETIME, FILETIME)>();
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        CloseHandle(handle);
        (ok != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) fn started_at(_pid: u32) -> Option<u64> {
    None
}

/// The callers' names as the windows show them, the outermost first: `chain[0]` ran the command. Ends at the first system process;
/// a caller that cannot be named is left out.
pub(crate) fn caller_names(chain: &[ProcInfo]) -> Vec<String> {
    let mut names: Vec<String> = chain.iter().take_while(|process| !is_system(process)).filter(|process| process.path.is_some()).map(display).collect();
    names.reverse();
    names
}

/// The shells a person types commands into.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "elvish", "pwsh", "powershell", "cmd"];

fn is_shell(process: &ProcInfo) -> bool {
    base_lower(process).is_some_and(|base| SHELLS.contains(&base.as_str()))
}

/// Whether the process only passes a command along to what it runs: a shell, `login`, `sudo`, `env`.
fn passes_along(process: &ProcInfo) -> bool {
    process.path.is_some() && (is_skipped(process) || is_shell(process))
}

/// Whether the shell was started to be typed into: none of its arguments is a script or a command to run, or an option that takes
/// one. Arguments that could not be read (Windows gives none) say nothing against it.
fn typed_into(shell: &ProcInfo) -> bool {
    shell.argv.iter().skip(1).all(|argument| match argument.strip_prefix("--") {
        Some(long) => !long.to_ascii_lowercase().contains("command"),
        None => argument.starts_with('-') && !argument.contains(['c', 'C']),
    })
}

/// The callers under the program on top, when the callers are what a terminal that ran the command for a person looks like: one
/// program on top (a terminal, a multiplexer) and nothing but shells, `login`, `sudo` and `env` under it, each of them named. On
/// Windows a console the desktop opened counts too, and then every caller is under it. `None` for anything else: a tool that runs
/// commands, a wrapper that gives a command a terminal of its own, a shell with no terminal above it, a caller that cannot be named.
fn under_a_terminal(chain: &[ProcInfo]) -> Option<&[ProcInfo]> {
    let callers = chain.iter().position(is_system).map_or(chain, |system| &chain[..system]);
    let from_the_desktop = cfg!(windows) && chain.get(callers.len()).and_then(base_lower).as_deref() == Some("explorer");
    let under = match callers.split_last() {
        Some((top, under)) if top.path.is_some() && !is_skipped(top) => under,
        Some(_) if from_the_desktop => callers,
        _ => return None,
    };
    under.iter().all(passes_along).then_some(under)
}

/// Whether nothing but shells, `login`, `sudo` and `env` stands between the command and its outermost caller, whatever that is: a
/// terminal that ran the command itself or handed it to a shell, or a console whose opener is gone. `chain[0]` ran the command. A
/// tool that runs commands from inside a terminal is a program in between, and a caller that cannot be named may be one. Like the
/// rest of this module it is a reading of what the caller looks like, which a program of the same user can stage.
pub(crate) fn no_tool_between(chain: &[ProcInfo]) -> bool {
    let callers = chain.iter().position(is_system).map_or(chain, |system| &chain[..system]);
    callers.split_last().is_some_and(|(top, under)| top.path.is_some() && under.iter().all(passes_along))
}

/// The shell a person at a terminal typed the command into, when the callers look like that (`under_a_terminal`) and the command
/// was run by a shell that was started to be typed into (`typed_into`), not by one that runs a script or a single command. It
/// decides what may be offered to a person, never what is allowed without one.
pub(crate) fn typing_shell(chain: &[ProcInfo], started: impl Fn(u32) -> Option<u64>) -> Option<Shell> {
    let shell = under_a_terminal(chain)?.first()?;
    if !is_shell(shell) || !typed_into(shell) {
        return None;
    }
    Some(Shell { pid: shell.pid, started: started(shell.pid)? })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_typed_at_a_terminal_is_remembered_by_its_shell() {
        let terminal = vec![
            p(40, 30, "/bin/zsh", &["-zsh"]),
            p(30, 20, "/usr/bin/login", &["login"]),
            p(20, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", &["Terminal"]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        assert_eq!(typing_shell(&terminal, |pid| Some(u64::from(pid) + 7)), Some(Shell { pid: 40, started: 47 }));
        let in_tmux = vec![p(40, 30, "/bin/bash", &["bash"]), p(30, 1, "/opt/homebrew/bin/tmux", &["tmux"]), p(1, 0, "/sbin/launchd", &[])];
        assert_eq!(typing_shell(&in_tmux, |_| Some(3)), Some(Shell { pid: 40, started: 3 }));
        let through_sudo = vec![
            p(50, 45, "/bin/bash", &["bash"]),
            p(45, 40, "/usr/bin/sudo", &["sudo"]),
            p(40, 20, "/bin/zsh", &["-zsh"]),
            p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ];
        assert_eq!(typing_shell(&through_sudo, |_| Some(3)), Some(Shell { pid: 50, started: 3 }), "the shell that ran the command, not the one under it");
    }

    #[test]
    fn every_shell_a_person_types_into_can_be_remembered() {
        for shell in SHELLS {
            let chain = vec![p(40, 20, &format!("/usr/local/bin/{shell}"), &[shell]), p(20, 1, "/usr/bin/kitty", &["kitty"])];
            assert_eq!(typing_shell(&chain, |_| Some(3)), Some(Shell { pid: 40, started: 3 }), "{shell}");
            assert!(no_tool_between(&chain), "{shell}");
        }
    }

    #[test]
    fn a_shell_that_runs_a_script_or_one_command_is_not_typed_into() {
        let under_a_terminal = |path: &str, argv: &[&str]| vec![p(40, 20, path, argv), p(20, 1, "/usr/bin/kitty", &["kitty"])];
        let typed = |path: &str, argv: &[&str]| typing_shell(&under_a_terminal(path, argv), |_| Some(3)).is_some();
        assert!(!typed("/bin/bash", &["bash", "deploy.sh"]), "a script");
        assert!(!typed("/bin/bash", &["bash", "-c", "lunport connect web-1"]), "one command");
        assert!(!typed("/bin/zsh", &["zsh", "-lc", "lunport connect web-1"]));
        assert!(!typed("/usr/bin/fish", &["fish", "--command", "lunport connect web-1"]));
        assert!(!typed("/usr/bin/nu", &["nu", "--commands", "lunport connect web-1"]));
        assert!(!typed("/usr/bin/pwsh", &["pwsh", "-Command", "lunport connect web-1"]));
        assert!(typed("/bin/bash", &["bash", "--login", "-i"]));
        assert!(typed("/bin/zsh", &["-zsh"]));
        assert!(typed("/usr/bin/fish", &["fish", "--interactive"]));
        assert!(typed("/bin/zsh", &[]), "arguments that were not read");
        // The shell still passes the command along: a terminal the app opened may hand its command to one.
        assert!(no_tool_between(&under_a_terminal("/bin/sh", &["sh", "-c", "lunport connect --id h1"])));
    }

    #[test]
    fn a_command_run_by_a_tool_or_through_a_wrapper_has_no_shell_to_remember() {
        let started = |_| Some(3);
        let by_a_tool = vec![
            p(50, 40, "/bin/zsh", &["zsh", "-c", "lunport connect web-1"]),
            p(40, 30, "/opt/homebrew/bin/node", &["node", "/opt/tool/cli.js"]),
            p(30, 20, "/bin/zsh", &["-zsh"]),
            p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ];
        assert_eq!(typing_shell(&by_a_tool, started), None);
        let wrapped = vec![
            p(50, 40, "/usr/bin/script", &["script"]),
            p(40, 20, "/bin/zsh", &["-zsh"]),
            p(20, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", &["Terminal"]),
        ];
        assert_eq!(typing_shell(&wrapped, started), None, "the command's own parent is not a shell");
        let orphan = vec![p(50, 1, "/bin/zsh", &["zsh"]), p(1, 0, "/sbin/launchd", &[])];
        assert_eq!(typing_shell(&orphan, started), None, "no terminal above the shell");
        let unreadable = vec![
            p(50, 40, "/bin/zsh", &["zsh"]),
            ProcInfo { pid: 40, ppid: 20, path: None, argv: Vec::new() },
            p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ];
        assert_eq!(typing_shell(&unreadable, started), None, "a caller that cannot be named");
        assert_eq!(typing_shell(&[], started), None);
    }

    #[test]
    fn callers_are_named_outermost_first_up_to_the_system() {
        let chain = vec![
            p(40, 30, "/bin/zsh", &["-zsh"]),
            ProcInfo { pid: 30, ppid: 20, path: None, argv: Vec::new() },
            p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        assert_eq!(caller_names(&chain), ["iTerm", "zsh"]);
        assert_eq!(caller_names(&[p(40, 1, "/bin/zsh", &["zsh"]), p(1, 0, "/sbin/launchd", &[])]), ["zsh"], "shells are callers too");
        assert!(caller_names(&[p(1, 0, "/sbin/launchd", &[])]).is_empty());
    }

    #[test]
    fn a_command_with_only_shells_under_its_outermost_caller_has_no_tool_in_between() {
        assert!(no_tool_between(&[p(20, 1, "/Applications/kitty.app/Contents/MacOS/kitty", &["kitty"]), p(1, 0, "/sbin/launchd", &[])]));
        let handed_to_a_shell = vec![
            p(40, 30, "/bin/zsh", &["-zsh"]),
            p(30, 20, "/usr/bin/login", &["login"]),
            p(20, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", &["Terminal"]),
        ];
        assert!(no_tool_between(&handed_to_a_shell));
        // A console that `start` opened: the command prompt that opened it is gone, and the chain ends at the console's own.
        assert!(no_tool_between(&[p(40, 30, r"C:\Windows\System32\cmd.exe", &[])]));
        let by_a_tool = vec![
            p(50, 40, "/bin/zsh", &["zsh", "-c", "lunport connect web-1"]),
            p(40, 30, "/opt/homebrew/bin/node", &["node", "/opt/tool/cli.js"]),
            p(30, 20, "/bin/zsh", &["-zsh"]),
            p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ];
        assert!(!no_tool_between(&by_a_tool));
        let run_by_the_tool_itself = vec![p(40, 30, "/opt/homebrew/bin/node", &["node"]), p(30, 20, "/bin/zsh", &["-zsh"]), p(20, 1, "/usr/bin/kitty", &["kitty"])];
        assert!(!no_tool_between(&run_by_the_tool_itself));
        let unreadable = vec![p(50, 40, "/bin/zsh", &["zsh"]), ProcInfo { pid: 40, ppid: 20, path: None, argv: Vec::new() }, p(20, 1, "/usr/bin/kitty", &["kitty"])];
        assert!(!no_tool_between(&unreadable), "a caller that cannot be named may be anything");
        assert!(!no_tool_between(&[p(1, 0, "/sbin/launchd", &[])]), "no caller at all");
        assert!(!no_tool_between(&[]));
    }

    #[test]
    fn a_windows_console_shell_is_remembered() {
        let started = |_| Some(3);
        let in_terminal = vec![
            p(40, 30, r"C:\Program Files\PowerShell\7\pwsh.exe", &[]),
            p(30, 20, r"C:\Program Files\WindowsApps\Terminal\WindowsTerminal.exe", &[]),
            p(20, 4, r"C:\Windows\explorer.exe", &[]),
        ];
        assert_eq!(typing_shell(&in_terminal, started), Some(Shell { pid: 40, started: 3 }));
        let console_window = vec![p(40, 20, r"C:\Windows\System32\cmd.exe", &[]), p(20, 4, r"C:\Windows\explorer.exe", &[])];
        // The desktop that opens a console window is Windows' own: elsewhere a program of that name is nothing special.
        let opened_from_the_desktop = cfg!(windows).then_some(Shell { pid: 40, started: 3 });
        assert_eq!(typing_shell(&console_window, started), opened_from_the_desktop);
        let from_a_service = vec![p(40, 20, r"C:\Windows\System32\cmd.exe", &[]), p(20, 4, r"C:\Windows\System32\svchost.exe", &[])];
        assert_eq!(typing_shell(&from_a_service, started), None);
    }

    #[test]
    fn a_shell_whose_start_cannot_be_read_is_not_remembered() {
        let terminal = vec![p(40, 20, "/bin/zsh", &["-zsh"]), p(20, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"])];
        assert_eq!(typing_shell(&terminal, |_| None), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn a_process_start_is_stable_and_gone_with_the_process() {
        let own = started_at(std::process::id());
        assert!(own.is_some());
        assert_eq!(own, started_at(std::process::id()));
        // Linux counts a start in ticks of a hundredth of a second: a test run alone reaches this line within one.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let born = started_at(pid);
        child.wait().unwrap();
        assert!(born.is_none() || born != own, "another process started at another moment");
        #[cfg(unix)]
        assert_eq!(started_at(pid), None, "a process that was reaped has no start");
    }

    fn p(pid: u32, ppid: u32, path: &str, argv: &[&str]) -> ProcInfo {
        ProcInfo { pid, ppid, path: Some(path.to_string()), argv: argv.iter().map(|s| s.to_string()).collect() }
    }

    /// identity 裡程式的那一段(`|` 之後):程式是 `path`、引數是 `argv`,夾在 ssh 與 iTerm2 之間。
    fn program_part(path: &str, argv: &[&str]) -> String {
        let chain = vec![
            p(50, 40, "/usr/bin/ssh", &["ssh"]),
            p(40, 10, path, argv),
            p(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
        ];
        identify(&chain).unwrap().identity.split_once('|').unwrap().1.to_string()
    }

    #[test]
    fn claude_code_running_ssh_names_the_app_and_the_program() {
        let chain = vec![
            p(50, 40, "/usr/bin/ssh", &["ssh", "web"]),
            p(40, 30, "/bin/zsh", &["zsh", "-c", "ssh web"]),
            p(30, 20, "/Users/u/Library/Application Support/Claude/claude-code/2.1/x/claude.app/Contents/MacOS/claude", &["claude"]),
            p(20, 10, "/Applications/Claude.app/Contents/Helpers/disclaimer", &["disclaimer"]),
            p(10, 1, "/Applications/Claude.app/Contents/MacOS/Claude", &["Claude"]),
            p(1, 0, "/sbin/launchd", &["launchd"]),
        ];
        let program = identify(&chain).unwrap();
        assert_eq!(program.chain, vec!["Claude", "disclaimer", "claude", "zsh", "ssh"]);
        assert_eq!(
            program.identity,
            "/Applications/Claude.app/Contents/MacOS/Claude|/Users/u/Library/Application Support/Claude/claude-code/2.1/x/claude.app/Contents/MacOS/claude"
        );
    }

    #[test]
    fn git_from_a_terminal_is_git_not_xcode_and_is_told_apart_from_claudes_git() {
        let terminal = vec![
            p(60, 50, "/usr/bin/ssh", &["ssh"]),
            p(50, 40, "/Applications/Xcode.app/Contents/Developer/usr/bin/git", &["git", "fetch"]),
            p(40, 30, "/bin/zsh", &["-zsh"]),
            p(30, 20, "/usr/bin/login", &["login"]),
            p(20, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", &["Terminal"]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        let program = identify(&terminal).unwrap();
        assert_eq!(program.chain, vec!["Terminal", "login", "zsh", "git", "ssh"]);
        assert_eq!(program.identity, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal|/Applications/Xcode.app/Contents/Developer/usr/bin/git");

        let claude = vec![
            p(60, 50, "/usr/bin/ssh", &["ssh"]),
            p(50, 40, "/Applications/Xcode.app/Contents/Developer/usr/bin/git", &["git", "fetch"]),
            p(40, 10, "/bin/zsh", &["zsh"]),
            p(10, 1, "/Applications/Claude.app/Contents/MacOS/Claude", &["Claude"]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        assert_ne!(identify(&claude).unwrap().identity, program.identity, "the same git under another app is another program");
    }

    #[test]
    fn interpreters_add_their_script_or_inline() {
        let script = vec![
            p(50, 40, "/usr/bin/ssh", &[]),
            p(40, 10, "/opt/node/bin/node", &["node", "--no-warnings", "/x/tool.js", "--flag"]),
            p(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &[]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        assert_eq!(identify(&script).unwrap().identity, "/Applications/iTerm.app/Contents/MacOS/iTerm2|/opt/node/bin/node + /x/tool.js");
        let inline = vec![
            p(50, 40, "/usr/bin/ssh", &[]),
            p(40, 10, "/usr/bin/python3.12", &["python3", "-c", "import os"]),
            p(10, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &[]),
        ];
        assert_eq!(identify(&inline).unwrap().identity, "/Applications/iTerm.app/Contents/MacOS/iTerm2|/usr/bin/python3.12 + <inline>");
    }

    #[test]
    fn an_interpreter_is_inline_only_when_the_flag_comes_before_the_script() {
        assert_eq!(program_part("/usr/bin/python3", &["python3", "tool.py", "-c", "cfg"]), "/usr/bin/python3 + tool.py");
        assert_eq!(program_part("/usr/bin/python3", &["python3", "-c", "code"]), "/usr/bin/python3 + <inline>");
        assert_eq!(program_part("/opt/node/bin/node", &["node", "-p", "process.env.X"]), "/opt/node/bin/node + <inline>");
        assert_eq!(program_part("/usr/bin/perl", &["perl", "-E", "say 1"]), "/usr/bin/perl + <inline>");
        assert_eq!(program_part("/opt/node/bin/node", &["node", "--no-warnings", "/x/tool.js", "--flag"]), "/opt/node/bin/node + /x/tool.js");
        assert_eq!(program_part("/opt/node/bin/node", &["node", "tool.js", "-e", "staging"]), "/opt/node/bin/node + tool.js");
        assert_eq!(
            program_part("/usr/bin/python3", &["python3", "/usr/bin/ansible-playbook", "site.yml", "-e", "@vars.yml"]),
            "/usr/bin/python3 + /usr/bin/ansible-playbook"
        );
        assert_eq!(program_part("/usr/bin/python3", &["python3"]), "/usr/bin/python3", "no script: the interpreter alone");
        assert_eq!(program_part("/usr/bin/python3", &["python3", "-u", "-B"]), "/usr/bin/python3", "options only: no script");
    }

    #[test]
    fn a_login_shell_is_marked_by_a_dash_in_argv0_not_in_its_path() {
        let chain = vec![
            p(60, 50, "/usr/bin/ssh", &["ssh"]),
            p(50, 40, "/opt/homebrew/bin/xonsh", &["-xonsh"]),
            p(40, 30, "/usr/bin/login", &["login", "-fp", "u"]),
            p(30, 1, "/Applications/iTerm.app/Contents/MacOS/iTerm2", &["iTerm2"]),
            p(1, 0, "/sbin/launchd", &[]),
        ];
        let program = identify(&chain).unwrap();
        assert_eq!(program.chain, vec!["iTerm", "login", "xonsh", "ssh"]);
        assert_eq!(program.identity, "/Applications/iTerm.app/Contents/MacOS/iTerm2|/Applications/iTerm.app/Contents/MacOS/iTerm2");
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_the_arguments_the_rules_read_are_kept() {
        assert_eq!(needed_args(Some("/bin/zsh"), strings(&["-zsh", "-c", "secret"])), strings(&["-zsh"]));
        assert_eq!(needed_args(Some("/usr/bin/python3"), strings(&["python3", "-c", "secret"])), strings(&["python3", "-c"]));
        assert_eq!(
            needed_args(Some("/opt/node/bin/node"), strings(&["node", "--no-warnings", "/x/tool.js", "--token", "t"])),
            strings(&["node", "--no-warnings", "/x/tool.js"])
        );
        assert_eq!(needed_args(Some("/usr/bin/python3.12"), strings(&["python3", "tool.py", "-c", "x"])), strings(&["python3", "tool.py"]));
        assert_eq!(needed_args(Some("/usr/bin/python3"), strings(&["python3"])), strings(&["python3"]));
        assert_eq!(needed_args(Some("/usr/bin/python3"), strings(&["python3", "-u", "-B"])), strings(&["python3", "-u", "-B"]), "options only: nothing to cut");
        assert_eq!(needed_args(Some(r"C:\x\Node.EXE"), strings(&["node", "app.js", "--token", "t"])), strings(&["node", "app.js"]), "an interpreter in any case");
        assert_eq!(needed_args(None, strings(&["whatever", "--token", "t"])), strings(&["whatever"]), "no path: not known to be an interpreter");
        assert!(needed_args(Some("/bin/zsh"), vec![]).is_empty());
    }

    #[test]
    fn keeping_fewer_arguments_never_changes_the_identity() {
        let cases: &[(&str, &[&str])] = &[
            ("/usr/bin/python3", &["python3", "tool.py", "-c", "cfg"]),
            ("/usr/bin/python3", &["python3", "-c", "code"]),
            ("/opt/node/bin/node", &["node", "--no-warnings", "/x/tool.js", "--token", "t"]),
            ("/opt/node/bin/node", &["node", "-p", "process.env.X"]),
            ("/usr/bin/perl", &["perl", "-E", "say 1"]),
            ("/usr/bin/python3", &["python3"]),
            ("/usr/bin/python3", &["python3", "-u", "-B"]),
            ("/opt/homebrew/bin/xonsh", &["-xonsh", "-c", "secret"]),
            ("/usr/bin/git", &["git", "fetch", "origin"]),
        ];
        for (path, argv) in cases {
            let kept = needed_args(Some(path), strings(argv));
            let kept: Vec<&str> = kept.iter().map(String::as_str).collect();
            assert_eq!(program_part(path, &kept), program_part(path, argv), "{path} {argv:?}");
        }
    }

    #[test]
    fn windows_paths_and_system_parents() {
        let chain = vec![
            p(50, 40, r"C:\Windows\System32\OpenSSH\ssh.exe", &[]),
            p(40, 30, r"C:\Program Files\PowerShell\7\pwsh.exe", &[]),
            p(30, 20, r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe", &[]),
            p(20, 4, r"C:\Windows\explorer.exe", &[]),
        ];
        let program = identify(&chain).unwrap();
        assert_eq!(program.chain, vec!["WindowsTerminal", "pwsh", "ssh"]);
        assert_eq!(
            program.identity,
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe|C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe"
        );
    }

    #[test]
    fn a_windows_exe_in_any_case_is_named_and_skipped_like_the_lowercase_one() {
        let chain = vec![
            p(50, 40, r"C:\Windows\System32\OpenSSH\SSH.Exe", &[]),
            p(40, 30, r"C:\Program Files\PowerShell\7\pwsh.exe", &[]),
            p(30, 20, r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe", &[]),
            p(20, 4, r"C:\Windows\explorer.exe", &[]),
        ];
        let program = identify(&chain).unwrap();
        assert_eq!(program.chain, vec!["WindowsTerminal", "pwsh", "SSH"], "the extension goes, the file's own case stays");
        assert_eq!(
            program.identity,
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe|C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe",
            "SSH.Exe is skipped like ssh.exe, so the program is the same one"
        );
    }

    /// `base_lower` 讀出的名稱:小寫、沒有 `.exe`(Windows 的 `SSH.EXE` 與 `ssh.exe` 是同一個程式),讀不到路徑 → None。
    #[test]
    fn the_base_name_is_lowercase_and_has_no_exe_extension() {
        assert_eq!(base_lower(&p(1, 0, r"C:\Windows\System32\OpenSSH\SSH.EXE", &[])).as_deref(), Some("ssh"));
        assert_eq!(base_lower(&p(1, 0, "/usr/bin/ssh", &[])).as_deref(), Some("ssh"));
        assert_eq!(base_lower(&p(1, 0, "/opt/homebrew/bin/SSH-Add", &[])).as_deref(), Some("ssh-add"));
        assert_eq!(base_lower(&ProcInfo { pid: 1, ppid: 0, path: None, argv: vec![] }), None);
    }

    #[test]
    fn file_name_drops_exe_in_any_case_and_never_cuts_inside_a_character() {
        assert_eq!(file_name(r"C:\x\ssh.exe"), "ssh");
        assert_eq!(file_name(r"C:\x\SSH.EXE"), "SSH");
        assert_eq!(file_name(r"C:\x\Ssh.eXe"), "Ssh");
        assert_eq!(file_name("/usr/bin/ssh"), "ssh", "no extension, nothing to drop");
        assert_eq!(file_name("/usr/bin/exe"), "exe", "`exe` without the dot is a name, not an extension");
        assert_eq!(file_name("/opt/日本.Exe"), "日本");
        assert_eq!(file_name("/opt/日本語"), "日本語", "the fourth byte from the end is inside a character: no slicing there");
        assert_eq!(file_name("/opt/a日本"), "a日本");
    }

    #[test]
    fn nothing_useful_is_unknown() {
        assert_eq!(identify(&[]), None);
        assert_eq!(identify(&[p(1, 0, "/sbin/launchd", &[])]), None);
        assert_eq!(identify(&[ProcInfo { pid: 9, ppid: 1, path: None, argv: vec![] }]), None, "a process we cannot read");
    }

    #[cfg(unix)]
    #[test]
    fn the_current_process_chain_starts_with_this_test_binary() {
        let chain = process_chain(std::process::id());
        assert!(!chain.is_empty());
        assert_eq!(chain[0].pid, std::process::id());
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let path = std::path::PathBuf::from(chain[0].path.clone().unwrap()).canonicalize().unwrap();
        assert_eq!(path, exe);
        assert!(chain.len() >= 2, "it has a parent");
    }

    #[cfg(unix)]
    #[test]
    fn pid_1_is_readable_so_the_walk_can_pass_root_owned_parents() {
        assert!(!process_chain(1).is_empty(), "launchd / init is readable");
    }

    #[cfg(unix)]
    #[test]
    fn a_live_process_keeps_only_what_the_rules_read_of_its_command_line() {
        use std::io::Read;

        // 等 shell 自己回報已啟動,避免 Linux 在 exec 尚未完成時讀到空的 /proc/<pid>/cmdline。
        // 它停在內建的 read(等 stdin,我們不關),後面還有指令,不會換成別的程式或留下子程序。
        let mut child = crate::process::spawn(
            std::process::Command::new("sh")
                .args(["-c", "printf R; read line; : secret-token"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped()),
        )
        .unwrap();
        let mut ready = [0];
        child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
        let pid = child.id();
        let chain = process_chain(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(&ready, b"R");
        assert!(!chain.is_empty(), "a child of ours is readable");
        assert_eq!(chain[0].pid, pid);
        assert_eq!(chain[0].argv, vec!["sh"], "only argv[0] of a program that is not an interpreter");
        assert!(chain.iter().all(|p| p.argv.iter().all(|a| !a.contains("secret-token"))));
    }

    #[test]
    fn a_process_that_is_gone_gives_an_empty_chain() {
        #[cfg(unix)]
        let mut child = crate::process::spawn(&mut std::process::Command::new("true")).unwrap();
        #[cfg(windows)]
        let mut child = crate::process::spawn(std::process::Command::new("cmd").args(["/C", "exit"])).unwrap();
        let pid = child.id();
        child.wait().unwrap();
        drop(child);
        assert!(process_chain(pid).is_empty());
    }

    /// `KERN_PROCARGS2` 的內容:`int argc`、執行時給的路徑、`padding` 個 NUL(含結尾那個)、之後的資料。
    fn procargs2(argc: i32, exec_path: &str, padding: usize, rest: &[u8]) -> Vec<u8> {
        let mut buf = argc.to_ne_bytes().to_vec();
        buf.extend_from_slice(exec_path.as_bytes());
        buf.extend(std::iter::repeat(0u8).take(padding));
        buf.extend_from_slice(rest);
        buf
    }

    #[test]
    fn procargs2_gives_argv_and_ignores_the_environment() {
        let buf = procargs2(2, "/opt/node/bin/node", 5, b"node\0/x/tool.js\0HOME=/Users/u\0TOKEN=secret\0");
        assert_eq!(parse_procargs2(&buf), Some(strings(&["node", "/x/tool.js"])));
    }

    #[test]
    fn procargs2_with_a_huge_argc_stops_where_the_buffer_ends() {
        let buf = procargs2(3_000_000, "/x", 2, b"a\0b\0c\0d\0");
        let argv = parse_procargs2(&buf).unwrap();
        assert!(argv.len() <= 8, "{} items out of an 8-byte tail", argv.len());
        assert_eq!(argv, strings(&["a", "b", "c", "d"]));
    }

    #[test]
    fn procargs2_that_does_not_parse_is_none_or_empty() {
        assert_eq!(parse_procargs2(&procargs2(1, "/x/no-nul-after-this", 0, b"")), None, "no NUL after the exec path");
        assert_eq!(parse_procargs2(&[1, 0]), None, "shorter than the argc field");
        assert_eq!(parse_procargs2(&[]), None);
        assert_eq!(parse_procargs2(&procargs2(-5, "/x", 1, b"a\0")), Some(vec![]), "a negative argc reads nothing");
        assert_eq!(parse_procargs2(&procargs2(0, "/x", 1, b"HOME=/\0")), Some(vec![]));
    }

    fn fake(pid: u32, ppid: u32) -> Option<ProcInfo> {
        Some(ProcInfo { pid, ppid, path: Some(format!("/x/{pid}")), argv: vec![] })
    }

    fn pids(chain: &[ProcInfo]) -> Vec<u32> {
        chain.iter().map(|p| p.pid).collect()
    }

    #[test]
    fn the_walk_stops_when_a_parent_is_already_in_the_chain() {
        let chain = walk(10, |pid| match pid {
            10 => fake(10, 20),
            20 => fake(20, 10),
            _ => None,
        });
        assert_eq!(pids(&chain), vec![10, 20]);
    }

    #[test]
    fn an_endless_chain_is_cut_at_64() {
        let chain = walk(100, |pid| fake(pid, pid + 1));
        assert_eq!(chain.len(), 64);
        assert_eq!((chain[0].pid, chain[63].pid), (100, 163));
    }

    #[test]
    fn a_process_that_is_its_own_parent_stops() {
        assert_eq!(pids(&walk(7, |pid| fake(pid, pid))), vec![7]);
    }

    #[test]
    fn an_unreadable_parent_ends_the_chain() {
        let chain = walk(10, |pid| if pid == 10 { fake(10, 20) } else { None });
        assert_eq!(pids(&chain), vec![10]);
        assert!(walk(10, |_| None).is_empty());
    }

    #[test]
    fn the_walk_ends_at_pid_1_and_never_reads_pid_0() {
        let chain = walk(5, |pid| match pid {
            5 => fake(5, 1),
            1 => fake(1, 0),
            _ => unreachable!("pid {pid} must not be read"),
        });
        assert_eq!(pids(&chain), vec![5, 1]);
    }

    #[test]
    fn a_replaced_linux_executable_keeps_its_original_path() {
        assert_eq!(without_deleted_suffix("/usr/bin/bash (deleted)".to_string()), "/usr/bin/bash");
        assert_eq!(without_deleted_suffix("/usr/bin/bash".to_string()), "/usr/bin/bash");
        assert_eq!(without_deleted_suffix("/opt/a (deleted)/bin/x".to_string()), "/opt/a (deleted)/bin/x", "only a suffix is dropped");
    }
}

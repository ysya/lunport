use super::{silent_command, Installation};
use crate::app_profile::CURRENT;
use flate2::read::GzDecoder;
use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

pub(super) fn bundle_of(executable: &Path) -> io::Result<&Path> {
    let bundle = executable
        .ancestors()
        .nth(3)
        .filter(|p| p.extension() == Some(OsStr::new("app")))
        .filter(|bundle| {
            bundle
                .join("Contents/MacOS")
                .join(CURRENT.identity().main_binary)
                == executable
        });
    bundle.ok_or_else(|| io::Error::other("Could not locate the running application bundle"))
}

pub(super) fn install(installed: &Installation, archive: &[u8], version: &str) -> io::Result<()> {
    let bundle = bundle_of(&installed.executable)?;
    let parent = bundle
        .parent()
        .ok_or_else(|| io::Error::other("Missing bundle directory"))?;
    let make_staging = |parent: &Path| {
        tempfile::Builder::new()
            .prefix(".lunport-update-")
            .tempdir_in(parent)
    };
    let (staging, needs_privileges) = match make_staging(parent) {
        Ok(staging) => (staging, false),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            (make_staging(&std::env::temp_dir())?, true)
        }
        Err(error) => return Err(error),
    };
    let candidate = unpack(archive, staging.path(), version)?;
    let requirement = signing_requirement();
    let valid = silent_command("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-R"])
        .arg(&requirement)
        .arg(&candidate)
        .status()?;
    if !valid.success() {
        return Err(io::Error::other(
            "The updated application bundle is not correctly code signed",
        ));
    }
    if needs_privileges {
        replace_with_authorization(bundle, &candidate, &requirement, version)?;
        return installed.restart(false);
    }
    if let Err(error) = swap(bundle, &candidate) {
        if error.kind() == io::ErrorKind::PermissionDenied {
            replace_with_authorization(bundle, &candidate, &requirement, version)?;
            return installed.restart(false);
        }
        return Err(error);
    }
    if let Err(error) = installed.restart(false) {
        if swap(bundle, &candidate).is_err() {
            // The old app remains recoverable if the destination changed unexpectedly.
            let _ = staging.keep();
        }
        return Err(error);
    }
    Ok(())
}

fn unpack(bytes: &[u8], destination: &Path, expected: &str) -> io::Result<PathBuf> {
    let identity = CURRENT.identity();
    let name = format!("{}.app", identity.product_name);
    let mut archive = tar::Archive::new(GzDecoder::new(bytes));
    let mut expanded_size = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?;
        let mut components = path.components();
        if components.next() != Some(Component::Normal(OsStr::new(&name)))
            || components.any(|c| !matches!(c, Component::Normal(_)))
            || !(entry.header().entry_type().is_file() || entry.header().entry_type().is_dir())
        {
            return Err(io::Error::other(
                "The update archive contains an unexpected path",
            ));
        }
        expanded_size = expanded_size.saturating_add(entry.size());
        if expanded_size > 1024 * 1024 * 1024 || !entry.unpack_in(destination)? {
            return Err(io::Error::other(
                "The update archive could not be extracted safely",
            ));
        }
    }
    let bundle = destination.join(name);
    let info: plist::Dictionary =
        plist::from_file(bundle.join("Contents/Info.plist")).map_err(io::Error::other)?;
    let read = |field| info.get(field).and_then(plist::Value::as_string);
    if read("CFBundleIdentifier") != Some(identity.app_id)
        || read("CFBundleExecutable") != Some(identity.main_binary)
        || read("LunportVersion").or_else(|| read("CFBundleShortVersionString")) != Some(expected)
        || !bundle
            .join("Contents/MacOS")
            .join(identity.main_binary)
            .is_file()
    {
        return Err(io::Error::other(
            "The update bundle does not match the selected application and version",
        ));
    }
    Ok(bundle)
}

fn signing_requirement() -> String {
    format!(
        "=identifier \"{}\" and certificate leaf = H\"{}\"",
        CURRENT.identity().app_id,
        crate::identity::PROJECT_CERT_LEAF_SHA1
    )
}

fn swap(first: &Path, second: &Path) -> io::Result<()> {
    let c_path = |path: &Path| {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid application path"))
    };
    let first = c_path(first)?;
    let second = c_path(second)?;
    // Both names remain in place until the filesystem commits the exchanged directory entries.
    let result = unsafe { libc::renamex_np(first.as_ptr(), second.as_ptr(), libc::RENAME_SWAP) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn replace_with_authorization(
    bundle: &Path,
    candidate: &Path,
    requirement: &str,
    version: &str,
) -> io::Result<()> {
    // The system prompt grants access to the app's directory. Only system executables run with
    // privileges. Authenticate the root-owned copy again immediately before the atomic exchange.
    const AUTHORIZE: &str = r#"on run argv
        set shellCode to item 1 of argv
        set swapCode to item 2 of argv
        set destination to item 3 of argv
        set sourceBundle to item 4 of argv
        set requirement to item 5 of argv
        set selectedVersion to item 6 of argv
        do shell script "/bin/sh -c " & quoted form of shellCode & " updater " & quoted form of swapCode & " " & quoted form of destination & " " & quoted form of sourceBundle & " " & quoted form of requirement & " " & quoted form of selectedVersion with administrator privileges
    end run"#;
    const COPY_AND_SWAP: &str = r#"set -eu
        work=$(/usr/bin/mktemp -d "${2%/*}/.lunport-update.XXXXXXXX")
        trap '/bin/rm -rf "$work"' EXIT
        /usr/bin/ditto "$3" "$work/replacement.app"
        /usr/bin/codesign --verify --deep --strict -R "$4" "$work/replacement.app"
        info="$work/replacement.app/Contents/Info.plist"
        version=$(/usr/libexec/PlistBuddy -c 'Print :LunportVersion' "$info" 2>/dev/null ||
            /usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$info")
        test "$version" = "$5"
        /usr/bin/osascript -l JavaScript -e "$1" "$2" "$work/replacement.app"
    "#;
    const SWAP: &str = r#"function run(argv) {
        ObjC.bindFunction("renamex_np", ["int", ["char *", "char *", "unsigned int"]]);
        if ($.renamex_np(argv[0], argv[1], 2) !== 0) throw Error("Could not replace the app");
    }"#;

    if silent_command("/usr/bin/osascript")
        .args(["-e", AUTHORIZE, COPY_AND_SWAP, SWAP])
        .arg(bundle)
        .arg(candidate)
        .arg(requirement)
        .arg(version)
        .status()?
        .success()
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Could not install the app bundle",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::fs;

    fn archive(version: &str, extra_entry: Option<&str>) -> Vec<u8> {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        let identity = CURRENT.identity();
        let app = format!("{}.app/Contents", identity.product_name);
        let info = plist::Dictionary::from_iter([
            (
                "CFBundleIdentifier",
                plist::Value::String(identity.app_id.into()),
            ),
            (
                "CFBundleExecutable",
                plist::Value::String(identity.main_binary.into()),
            ),
            (
                "CFBundleShortVersionString",
                plist::Value::String(version.into()),
            ),
        ]);
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &info).unwrap();
        let files = [
            (format!("{app}/Info.plist"), xml.as_slice()),
            (
                format!("{app}/MacOS/{}", identity.main_binary),
                b"executable".as_slice(),
            ),
        ];
        for (path, data) in files.into_iter().chain(
            extra_entry
                .into_iter()
                .map(|path| (path.into(), b"unexpected".as_slice())),
        ) {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o755);
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, path, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn rejects_a_signed_archive_with_a_different_bundle_version_or_external_entry() {
        let good = archive("2.3.0", None);
        assert!(unpack(&good, tempfile::tempdir().unwrap().path(), "2.3.0").is_ok());
        assert!(unpack(&good, tempfile::tempdir().unwrap().path(), "2.4.0").is_err());
        let unexpected = archive("2.3.0", Some("Another.app/Contents/executable"));
        assert!(unpack(&unexpected, tempfile::tempdir().unwrap().path(), "2.3.0").is_err());
    }

    #[test]
    fn bundle_exchange_never_moves_a_partial_replacement_into_place() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("Lunport.app");
        let replacement = dir.path().join("Replacement.app");
        fs::create_dir(&installed).unwrap();
        fs::write(installed.join("old"), b"").unwrap();
        assert!(swap(&installed, &replacement).is_err());
        assert!(installed.join("old").is_file());
        fs::create_dir(&replacement).unwrap();
        fs::write(replacement.join("new"), b"").unwrap();
        swap(&installed, &replacement).unwrap();
        assert!(installed.join("new").is_file());
        assert!(replacement.join("old").is_file());
    }
}

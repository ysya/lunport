#!/usr/bin/env bash
# Exercise the exact candidate's installer formats on an isolated release runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || { echo 'Disposable GitHub runner required.' >&2; exit 1; }
asset_dir="$(realpath "${1:?Candidate package directory required}")"
version="${2:?Candidate version required}"
platform="${RUNNER_OS:?}"
scratch="$(mktemp -d "${RUNNER_TEMP:?}/lunport-native-upgrade.XXXXXX")"
mount=''
cleanup() {
  if [[ -n "$mount" ]]; then hdiutil detach "$mount" -force || true; fi
  if [[ "$platform" == Linux ]]; then
    # RPM installs into a disposable root owned by root.
    sudo chown -hR -- "$(id -u):$(id -g)" "$scratch"
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT
baseline=(2.2.0)
if [[ "$(LUNPORT_CANDIDATE_VERSION="$version" node --input-type=module -e 'import {compareVersions} from "./scripts/beta-channel.mjs"; console.log(compareVersions(process.env.LUNPORT_CANDIDATE_VERSION, "2.3.0-2"))')" -gt 0 ]]; then
  baseline+=(2.3.0-2)
fi

asset() {
  local old_version="$1" name="$2" folder="$3" expected actual
  gh release download "v$old_version" --repo "$GITHUB_REPOSITORY" --dir "$folder" --pattern "$name"
  expected="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/v$old_version" --jq ".assets[] | select(.name == \"$name\") | .digest")"
  actual="$(shasum -a 256 "$folder/$name" | cut -d ' ' -f 1)"
  [[ "$expected" == "sha256:$actual" ]] || { echo "Published package digest mismatch: $name" >&2; exit 1; }
}

for old in "${baseline[@]}"; do
  echo "Verifying package upgrades from $old to $version"
  work="$scratch/$old"
  mkdir "$work"
  if [[ "$platform" == macOS ]]; then
    app_archive="Lunport_${version}_universal.app.tar.gz"
    asset "$old" "Lunport_${old}_universal.app.tar.gz" "$work"
    tar -xzf "$work/Lunport_${old}_universal.app.tar.gz" -C "$work"
    bash scripts/macos-signing.sh verify "$work/Lunport.app"
    mv "$work/Lunport.app" "$work/Previous.app"
    tar -xzf "$asset_dir/$app_archive" -C "$work"
    bash scripts/macos-signing.sh verify "$work/Lunport.app"
    test "$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$work/Lunport.app/Contents/Info.plist")" = "$version"
    if [[ "$old" == "${baseline[0]}" ]]; then
      mkdir "$work/disk-image"
      hdiutil attach -noautoopen -nobrowse -readonly -mountpoint "$work/disk-image" "$asset_dir/Lunport_${version}_universal.dmg"
      mount="$work/disk-image"
      bash scripts/macos-signing.sh verify "$mount/Lunport.app"
      cmp "$mount/Lunport.app/Contents/MacOS/lunport" "$work/Lunport.app/Contents/MacOS/lunport"
      hdiutil detach "$mount"
      mount=''
      bash "$(dirname "$0")/validate-macos-package-preferences.sh" "$work/Previous.app" "$work/Lunport.app"
    fi
    continue
  fi

  arch="$(uname -m)"
  if [[ "$arch" == aarch64 ]]; then
    deb_arch=arm64
    image_arch=aarch64
  else
    deb_arch=amd64
    image_arch=amd64
  fi
  deb="Lunport_${version}_$deb_arch.deb"
  rpm="Lunport-${version}-1.$arch.rpm"
  image="Lunport_${version}_$image_arch.AppImage"
  old_deb="Lunport_${old}_$deb_arch.deb"
  old_rpm="Lunport-${old}-1.$arch.rpm"
  old_image="Lunport_${old}_$image_arch.AppImage"
  asset "$old" "$old_deb" "$work"
  asset "$old" "$old_rpm" "$work"
  asset "$old" "$old_image" "$work"

  package="$(dpkg-deb -f "$asset_dir/$deb" Package)"
  test "$(dpkg-deb -f "$work/$old_deb" Package)" = "$package"
  v_before="$(dpkg-deb -f "$work/$old_deb" Version)"
  v_after="$(dpkg-deb -f "$asset_dir/$deb" Version)"
  dpkg --compare-versions "$v_after" gt "$v_before"
  sudo apt-get install -y "$work/$old_deb"
  sudo apt-get install -y "$asset_dir/$deb"
  test "$(dpkg-query -W -f '${Version}' "$package")" = "$v_after"
  sudo apt-get purge -y "$package"

  mkdir "$work/rpm"
  sudo rpm --root "$work/rpm" --initdb
  rpm_name="$(rpm -qp --queryformat '%{NAME}' "$asset_dir/$rpm")"
  test "$(rpm -qp --queryformat '%{NAME}' "$work/$old_rpm")" = "$rpm_name"
  sudo rpm --root "$work/rpm" --nodeps -i "$work/$old_rpm"
  sudo rpm --root "$work/rpm" --nodeps -U "$asset_dir/$rpm"
  test "$(sudo rpm --root "$work/rpm" --queryformat '%{VERSION}-%{RELEASE}' -q "$rpm_name")" =     "$(rpm -qp --queryformat '%{VERSION}-%{RELEASE}' "$asset_dir/$rpm")"
  test -x "$work/rpm/usr/bin/lunport"

  install -m 755 "$work/$old_image" "$work/Lunport.AppImage"
  mkdir "$work/old-image" "$work/new-image"
  (cd "$work/old-image" && ../Lunport.AppImage --appimage-extract usr/bin/lunport)
  test -x "$work/old-image/squashfs-root/usr/bin/lunport"
  install -m 755 "$asset_dir/$image" "$work/Lunport.AppImage.new"
  mv "$work/Lunport.AppImage.new" "$work/Lunport.AppImage"
  cmp "$asset_dir/$image" "$work/Lunport.AppImage"
  (cd "$work/new-image" && ../Lunport.AppImage --appimage-extract usr/bin/lunport)
  test -x "$work/new-image/squashfs-root/usr/bin/lunport"
  if cmp -s "$work/old-image/squashfs-root/usr/bin/lunport" "$work/new-image/squashfs-root/usr/bin/lunport"; then
    echo 'The AppImage still contains the earlier executable.' >&2
    exit 1
  fi
  APPIMAGE_EXTRACT_AND_RUN=1 "$work/Lunport.AppImage" --help | grep -F 'Usage: lunport-desktop'
done

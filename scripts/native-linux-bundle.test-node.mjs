import assert from "node:assert/strict";
import test from "node:test";
import { nativeAppImageExclusions, nativeLinuxPackages } from "./native-linux-bundle.mjs";

const files = { "/usr/share/applications/example.desktop": "fixture.desktop" };

test("native Debian packages require the window libraries and Vulkan loader", () => {
  const { deb } = nativeLinuxPackages(files, "x64");
  assert.deepEqual(deb, {
    files,
    depends: ["libfreetype6", "libxcb1", "libxkbcommon0", "libxkbcommon-x11-0", "libvulkan1"],
    recommends: ["mesa-vulkan-drivers | vulkan-icd"],
  });
});

test("native RPMs use distro-neutral 64-bit capabilities on both release targets", () => {
  const expected = ["libfreetype.so.6", "libxcb.so.1", "libxkbcommon.so.0", "libxkbcommon-x11.so.0", "libvulkan.so.1"];
  for (const arch of ["x64", "arm64", "x86_64", "aarch64"]) {
    assert.deepEqual(nativeLinuxPackages(files, arch).rpm, {
      files,
      depends: expected.map(name => name + "()(64bit)"),
    });
  }
  assert.deepEqual(nativeLinuxPackages(files, "i686").rpm.depends, expected);
});

test("native AppImages use the host's Vulkan loader", () => {
  assert.deepEqual(nativeLinuxPackages(files, "x64").appimage, { files });
  assert.equal(nativeAppImageExclusions(undefined), "libvulkan.so.1");
  assert.equal(nativeAppImageExclusions("libGL.so.1;libvulkan.so.1"), "libGL.so.1;libvulkan.so.1");
});

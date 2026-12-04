// Native GPUI links these libraries directly. Its Vulkan loader is opened at runtime.
const libraries = [
  ["libfreetype6", "libfreetype.so.6"],
  ["libxcb1", "libxcb.so.1"],
  ["libxkbcommon0", "libxkbcommon.so.0"],
  ["libxkbcommon-x11-0", "libxkbcommon-x11.so.0"],
  ["libvulkan1", "libvulkan.so.1"],
];

export function nativeLinuxPackages(files, arch) {
  // RPM's shared-library capabilities use the same 64-bit suffix on x86 and Arm.
  const suffix = ["x86_64", "aarch64", "x64", "arm64"].includes(arch) ? "()(64bit)" : "";
  return {
    deb: {
      files,
      depends: libraries.map(([name]) => name),
      recommends: ["mesa-vulkan-drivers | vulkan-icd"],
    },
    rpm: { files, depends: libraries.map(([, name]) => name + suffix) },
    appimage: { files },
  };
}

export function nativeAppImageExclusions(value) {
  // Allow the host Vulkan loader to discover and load the host's installed drivers.
  return [...new Set([...(value?.split(";").filter(Boolean) ?? []), "libvulkan.so.1"])].join(";");
}

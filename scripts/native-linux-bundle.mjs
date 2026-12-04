import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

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

const packageTools = {
  linuxdeploy: {
    project: "linuxdeploy/linuxdeploy",
    release: "1-alpha-20251107-1",
    sha256: {
      x86_64: "c20cd71e3a4e3b80c3483cef793cda3f4e990aca14014d23c544ca3ce1270b4d",
      aarch64: "620095110d693282b8ebeb244a95b5e911cf8f65f76c88b4b47d16ae6346fcff",
    },
  },
  runtime: {
    project: "AppImage/type2-runtime",
    release: "20251108",
    sha256: {
      x86_64: "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d",
      aarch64: "00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444",
    },
  },
  appimagetool: {
    project: "AppImage/appimagetool",
    release: "1.9.1",
    sha256: {
      x86_64: "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0",
      aarch64: "f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158",
    },
  },
};

function run(program, args, options) {
  return execFileSync(program, args, { stdio: "inherit", ...options });
}

function copy(from, to) {
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
}

function text(to, value) {
  mkdirSync(dirname(to), { recursive: true });
  writeFileSync(to, value);
}

function installFiles(root, context, executable) {
  const { appId, mainBinary, productName } = context.identity;
  const icon = join(context.root, "src-tauri/icons/128x128.png");
  const desktop = join(root, "usr/share/applications", mainBinary + ".desktop");
  const entry = [
    "[Desktop Entry]", "Type=Application", `Name=${productName}`, `Exec=${mainBinary}`, `Icon=${mainBinary}`,
    "Categories=Network;RemoteAccess;", "Terminal=false", "",
  ].join("\n");
  text(desktop, entry);
  // The portal looks up the application's reverse-DNS ID. Keep the menu launcher at its old path.
  text(join(dirname(desktop), appId + ".desktop"), entry + "NoDisplay=true\n");
  const installedIcon = join(root, "usr/share/icons/hicolor/128x128/apps", mainBinary + ".png");
  copy(icon, installedIcon);
  for (const [size, iconName] of [["32x32", "32x32.png"], ["256x256", "128x128@2x.png"]]) {
    copy(join(context.root, "src-tauri/icons", iconName), join(root, "usr/share/icons/hicolor", size, "apps", mainBinary + ".png"));
  }
  const installedBinary = join(root, "usr/bin", mainBinary);
  copy(executable, installedBinary);
  chmodSync(installedBinary, 0o755);
  return { desktop, installedIcon };
}

function tool(name, arch, work) {
  const { project, release, sha256 } = packageTools[name];
  const filename = `${name}-${arch}${name === "runtime" ? "" : ".AppImage"}`;
  const destination = join(work, filename);
  run("curl", ["--fail", "--silent", "--show-error", "--location", "--retry", "3", "-o", destination,
    `https://github.com/${project}/releases/download/${release}/${filename}`]);
  if (createHash("sha256").update(readFileSync(destination)).digest("hex") !== sha256[arch]) {
    throw new Error(`${filename} failed SHA-256 verification`);
  }
  chmodSync(destination, 0o755);
  return destination;
}

export function buildLinuxPackage(context, { executable, family, arch }) {
  const { config, identity, output, profile, version } = context;
  const name = identity.packageName ?? (profile === "production" ? identity.mainBinary : identity.mainBinary + "-dev");
  const target = context.assets.find(asset => asset.key === `${family}-${arch}`);
  if (!target) throw new Error("Linux release packages support x86_64 and aarch64");
  const dest = join(output, target.name);
  const work = mkdtempSync(join(tmpdir(), "lunport-package-"));
  try {
    const stage = join(work, "stage");
    const { desktop, installedIcon } = installFiles(stage, context, executable);
    const relation = config.bundle.linux[family];
    const os = nativeLinuxPackages({}, arch)[family];
    const description = `${identity.productName} — Your SSH workspace`;
    if (family === "appimage") {
      const env = { ...process.env, APPIMAGE_EXTRACT_AND_RUN: "1", ARCH: arch,
        LINUXDEPLOY_EXCLUDED_LIBRARIES: nativeAppImageExclusions(process.env.LINUXDEPLOY_EXCLUDED_LIBRARIES) };
      run(tool("linuxdeploy", arch, work), ["--appdir", stage, "--executable", executable, "--desktop-file", desktop,
        "--icon-file", installedIcon], { cwd: work, env });
      const runtime = tool("runtime", arch, work);
      run(tool("appimagetool", arch, work), ["--runtime-file", runtime, stage, dest], { cwd: work, env });
      return;
    }
    if (family === "deb") {
      const architecture = arch === "x86_64" ? "amd64" : "arm64";
      const deps = [...os.depends, "libgtk-3-0t64 | libgtk-3-0", "libasound2t64 | libasound2", "libwebkit2gtk-4.1-0"];
      text(join(stage, "DEBIAN/control"), [
        `Package: ${name}`, `Version: ${version}`, "Section: net", "Priority: optional",
        `Architecture: ${architecture}`, `Maintainer: ${identity.publisher}`,
        `Depends: ${deps.join(", ")}`, `Recommends: ${os.recommends.join(", ")}`,
        ...["Provides", "Conflicts", "Replaces"].flatMap(field => {
          const values = relation[field.toLowerCase()];
          return values?.length ? [`${field}: ${values.join(", ")}`] : [];
        }),
        `Description: ${description}`, "",
      ].join("\n"));
      run("dpkg-deb", ["--root-owner-group", "--build", stage, dest]);
      return;
    }
    // RPM treats the numeric beta suffix as another version component.
    const rpmVersion = version.replace("-", ".");
    const spec = join(work, "app.spec");
    text(spec, [
      `Name: ${name}`, `Version: ${rpmVersion}`, "Release: 1",
      `Summary: ${description}`, "License: PolyForm Noncommercial 1.0.0",
      ...[...os.depends, "libwebkit2gtk-4.1.so.0()(64bit)"].map(capability => `Requires: ${capability}`),
      ...["Provides", "Obsoletes"].flatMap(field => (relation[field.toLowerCase()] ?? []).map(value => `${field}: ${value}`)),
      "%description", description, "%install", 'mkdir -p "%{buildroot}"', `cp -a "${stage}/usr" "%{buildroot}/usr"`,
      "%files", "/usr/bin/*", "/usr/share/applications/*", "/usr/share/icons/hicolor/*/apps/*", "",
    ].join("\n"));
    run("rpmbuild", ["-bb", "--target", arch, "--define", `_topdir ${work}`, "--define", "_build_id_links none",
      "--define", "_rpmfilename package.rpm", spec]);
    copy(join(work, "RPMS/package.rpm"), dest);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

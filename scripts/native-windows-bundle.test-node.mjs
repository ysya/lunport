import assert from "node:assert/strict";
import test from "node:test";
import { windowsComponentGuid, staticWindowsRuntime, windowsRuntimeImports, windowsVersionResource } from "./native-windows-bundle.mjs";

test("native Windows builds add static CRT without replacing compiler flags", () => {
  assert.deepEqual(staticWindowsRuntime({ RUSTFLAGS: "-C debuginfo=1" }), {
    RUSTFLAGS: "-C debuginfo=1 -C target-feature=+crt-static",
  });
  assert.deepEqual(staticWindowsRuntime({ CARGO_ENCODED_RUSTFLAGS: "-C\x1fdebuginfo=1" }), {
    CARGO_ENCODED_RUSTFLAGS: "-C\x1fdebuginfo=1\x1f-C\x1ftarget-feature=+crt-static",
  });
});

test("Windows PE verification spots a separate Visual C++ redistributable", () => {
  const system = "\tDLL Name: KERNEL32.dll\n\tDLL Name: ucrtbase.dll\n";
  assert.deepEqual(windowsRuntimeImports(system), []);
  assert.deepEqual(windowsRuntimeImports(system + "\tDLL Name: VCRUNTIME140_1.dll\n\tDLL Name: msvcp140.dll\n"),
    ["VCRUNTIME140_1.dll", "msvcp140.dll"]);
  assert.throws(() => windowsRuntimeImports("not a PE executable"), /no readable PE import table/);
});

test("the main WiX component IDs match the released package namespace", () => {
  assert.equal(windowsComponentGuid("dev.ysya.lunport"), "934373e7-1017-57eb-bdeb-bb6b4588c0ce");
  assert.equal(windowsComponentGuid("dev.ysya.lunport.dev"), "2606cebb-5d75-5efc-b345-b8f901250017");
});

test("the desktop version resource preserves the profile identity and beta build number", () => {
  const resource = windowsVersionResource({
    mainBinary: "lunport", productName: "Lunport Dev", publisher: "Example",
  }, "2.4.0-3");
  assert.match(resource, /FILEVERSION 2,4,0,3/);
  assert.match(resource, /VALUE "OriginalFilename", "lunport\.exe\\0"/);
  assert.match(resource, /VALUE "ProductName", "Lunport Dev\\0"/);
  assert.match(resource, /VALUE "ProductVersion", "2\.4\.0-3\\0"/);
  assert.ok(!resource.includes("\0"));
});

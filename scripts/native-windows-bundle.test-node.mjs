import assert from "node:assert/strict";
import test from "node:test";
import { staticWindowsRuntime, windowsRuntimeImports } from "./native-windows-bundle.mjs";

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

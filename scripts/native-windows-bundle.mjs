export function staticWindowsRuntime(env) {
  if (env.CARGO_ENCODED_RUSTFLAGS !== undefined) {
    const CARGO_ENCODED_RUSTFLAGS =
      [env.CARGO_ENCODED_RUSTFLAGS, "-C", "target-feature=+crt-static"].filter(Boolean).join("\x1f");
    return { ...env, CARGO_ENCODED_RUSTFLAGS };
  }
  const RUSTFLAGS = [env.RUSTFLAGS, "-C target-feature=+crt-static"].filter(Boolean).join(" ");
  return { ...env, RUSTFLAGS };
}

export function windowsRuntimeImports(dump) {
  const imports = [...dump.matchAll(/^\s*DLL Name:\s*(\S+)\s*$/gim)].map(match => match[1]);
  if (imports.length === 0) throw new Error("The executable has no readable PE import table.");
  // The supported Windows releases provide UCRT. These DLLs require a separate Visual C++ redistributable.
  return imports.filter(name => /^(?:vcruntime|msvcp|concrt)\d[^.]*\.dll$/i.test(name));
}

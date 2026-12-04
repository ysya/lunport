#!/usr/bin/env node
// Build the console program that starts the Windows desktop and waits for it.
import { copyFileSync, existsSync, mkdirSync, realpathSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { CONSOLE_HELPER_CRATE, REPOSITORY, consoleHelper } from "./identity.mjs";
import { staticWindowsRuntime } from "./native-windows-bundle.mjs";

export function hostTriple(rustcVersion) {
  const triple = /^host: (\S+)$/m.exec(rustcVersion)?.[1];
  if (!triple) throw new Error("rustc -vV names no host");
  return triple;
}

export function installedName(helper, triple) {
  if (!/^[a-z0-9][a-z0-9_-]*$/i.test(helper)) throw new Error("Invalid console helper name");
  return helper + (triple.includes("-windows-") ? ".exe" : "");
}

export function builtExecutable(messages, name) {
  const executables = messages
    .split("\n")
    .filter(line => line.startsWith("{"))
    .map(line => JSON.parse(line))
    .filter(message => message.reason === "compiler-artifact" && message.executable && message.target?.name === name)
    .map(message => message.executable);
  if (executables.length !== 1) throw new Error(`cargo built ${executables.length} executables named ${name}`);
  return executables[0];
}

function build(root, helper, triple, env) {
  const buildEnv = triple.endsWith("-windows-msvc") ? staticWindowsRuntime(env) : env;
  const manifest = join(root, CONSOLE_HELPER_CRATE);
  const messages = execFileSync("cargo", ["build", "--release", "--locked", "--manifest-path", manifest,
    "--target", triple, "--message-format=json-render-diagnostics"],
  { cwd: root, env: buildEnv, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 64 * 1024 * 1024 });
  return builtExecutable(messages, helper);
}

const rustcHost = () => hostTriple(execFileSync("rustc", ["-vV"], { encoding: "utf8" }));

export function main(argv, { host = rustcHost, env = process.env } = {}) {
  const options = { root: { type: "string" }, from: { type: "string" }, "copy-to": { type: "string" } };
  const { values } = parseArgs({ args: argv, options });
  if (!values["copy-to"]) throw new Error("Specify --copy-to for the console helper");
  const root = resolve(values.root ?? REPOSITORY);
  const helper = consoleHelper(root);
  const triple = host();
  const from = values.from === undefined ? build(root, helper, triple, env) : resolve(values.from);
  if (!existsSync(from)) throw new Error("No built console helper at the supplied path");
  const directory = resolve(values["copy-to"]);
  mkdirSync(directory, { recursive: true });
  const destination = join(directory, installedName(helper, triple));
  if (destination !== from) copyFileSync(from, destination);
  return destination;
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  console.log(main(process.argv.slice(2)));
}

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { cpus, tmpdir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { build, preview } from "vite";

const root = fileURLToPath(new URL("../../", import.meta.url));
const bench = path.join(root, "native-terminal/bench");
const warmup = 12;
const measured = 90;
const trials = 4;
const intervalMs = 37;
const scenarios = ["vim-redraw", "single-pane-edit"];
const steps = warmup + measured;
const fixture = JSON.parse(await readFile(path.join(root, "tests/browser/fixtures/ubuntu-vim-startup.json"), "utf8"));

function workload(scenario) {
  return { intervalMs, captures: Array.from({ length: 4 }, (_, pane) => {
    const { editor, rows, cols, chunks } = fixture.captures[pane % fixture.captures.length];
    const screen = Buffer.concat(chunks.map(chunk => Buffer.from(chunk, "base64")));
    const count = scenario === "single-pane-edit" && pane > 0 ? 1 : steps;
    const frames = Array.from({ length: count }, (_, step) => {
      const marker = Buffer.from(`\x1b[${rows};1H\x1b[2Kframe-${step}-pane-${pane}`);
      const frame = step === 0 || scenario === "vim-redraw" ? Buffer.concat([screen, marker]) : marker;
      assert.ok(frame.length <= 16 * 1024, "one benchmark update must fit one native replay chunk");
      return frame.toString("base64");
    });
    return { editor, rows, cols, chunks: frames };
  }) };
}

function percentile(values, p) {
  const sorted = values.toSorted((a, b) => a - b);
  const at = (sorted.length - 1) * p;
  return sorted[Math.floor(at)] + (at % 1) * (sorted[Math.ceil(at)] - sorted[Math.floor(at)]);
}

async function measure(executable, args, helper, scenario, engine) {
  const proc = spawn(executable, args, { stdio: ["ignore", "pipe", "inherit"] });
  const closed = once(proc, "close");
  const lines = createInterface({ input: proc.stdout });
  const timeout = setTimeout(() => proc.kill(), 45_000);
  try {
    for await (const line of lines) {
      const result = JSON.parse(line);
      if (result.error) throw new Error(result.error);
      assert.equal(result.samples.length, steps);
      let previous = 0;
      const samples = result.samples.map(({ arrivalMs, rendererMs, nextFrameMs }) => {
        const gapMs = arrivalMs - previous;
        previous = arrivalMs;
        assert.ok([gapMs, rendererMs, nextFrameMs].every(Number.isFinite));
        assert.ok(gapMs > 0 && rendererMs >= 0 && nextFrameMs >= rendererMs);
        return { gapMs, rendererMs, nextFrameMs };
      }).slice(warmup);
      assert.deepEqual(result.rows, Array.from({ length: 4 }, (_, i) =>
        `frame-${scenario === "single-pane-edit" && i > 0 ? 0 : steps - 1}-pane-${i}`));
      assert.equal(result.pids.host, proc.pid);
      await delay(250);
      const pids = Object.values(result.pids).filter(pid => pid > 0);
      if (engine === "webkit") assert.ok(result.pids.web > 0 && result.pids.network > 0);
      // A role can have no dedicated process. Count each live PID once.
      const footprint = {};
      for (const pid of new Set(pids)) {
        const role = Object.keys(result.pids).filter(k => result.pids[k] === pid).join("+");
        const bytes = Number(execFileSync(helper, ["--footprint", String(pid)], { encoding: "utf8" }));
        assert.ok(bytes > 0, `missing ${role} footprint`);
        footprint[role] = bytes;
      }
      assert.equal(result.display?.length, 2);
      return { samples, footprint, display: result.display, maximumFramesPerSecond: result.maximumFramesPerSecond };
    }
    throw new Error(`${engine} exited or timed out before completing ${scenario}. Keep the test windows visible.`);
  } finally {
    clearTimeout(timeout);
    lines.close();
    proc.kill();
    await closed;
  }
}

async function run() {
  assert.equal(process.platform, "darwin", "the reference host uses macOS WebKit");
  const dir = await mkdtemp(path.join(tmpdir(), "lunport-terminal-bench-"));
  const site = path.join(dir, "site");
  const helper = path.join(dir, "webkit-host");
  let server;
  try {
    execFileSync("xcrun", ["clang", "-O2", "-fobjc-arc", "-framework", "AppKit", "-framework", "WebKit",
      path.join(bench, "webkit-host.m"), "-o", helper], { stdio: "inherit" });
    const cargo = ["--locked", "--manifest-path", path.join(root, "native-terminal/Cargo.toml")];
    execFileSync("cargo", ["build", "--bin", "lunport-terminal-replay", "--release", ...cargo], { stdio: "inherit", cwd: root });
    const metadata = JSON.parse(execFileSync("cargo", ["metadata", "--no-deps", "--format-version", "1", ...cargo], { cwd: root }));
    const binary = path.join(metadata.target_directory, "release/lunport-terminal-replay");
    await build({ root, logLevel: "error", build: { outDir: site, rolldownOptions: { input: path.join(bench, "webkit.html") } } });
    for (const scenario of scenarios) {
      await writeFile(path.join(site, `${scenario}.json`), JSON.stringify(workload(scenario)));
    }
    server = await preview({ root, logLevel: "error", build: { outDir: site }, preview: { host: "127.0.0.1", port: 0, open: false } });
    const url = new URL("native-terminal/bench/webkit.html", server.resolvedUrls.local[0]);
    const runs = [];
    for (let trial = 0; trial < trials; trial++) {
      for (const scenario of scenarios) {
        const engines = trial % 2 === 0 ? ["webkit", "gpui"] : ["gpui", "webkit"];
        for (const engine of engines) {
          console.error(`Starting ${trial + 1}/${trials} ${scenario} ${engine}`);
          url.searchParams.set("scenario", scenario);
          const result = engine === "webkit" ? await measure(helper, [url.href], helper, scenario, engine)
            : await measure(binary, ["--benchmark", String(intervalMs), path.join(site, `${scenario}.json`)], helper, scenario, engine);
          if (runs.length) assert.deepEqual(result.display, runs[0].display, "use the same display and scale for both windows");
          runs.push({ engine, scenario, trial, ...result });
          const gap = percentile(result.samples.map(sample => sample.gapMs), .5);
          console.error(`Completed ${result.samples.length} samples, median interval ${gap.toFixed(1)} ms`);
        }
      }
    }
    const summary = [];
    for (const scenario of scenarios) {
      for (const engine of ["webkit", "gpui"]) {
        const group = runs.filter(run => run.engine === engine && run.scenario === scenario);
        const samples = group.flatMap(run => run.samples);
        const footprints = group.map(run => Object.values(run.footprint).reduce((a, b) => a + b, 0));
        const timings = {};
        for (const key of ["gapMs", "rendererMs", "nextFrameMs"]) {
          const values = samples.map(sample => sample[key]);
          timings[key] = { p50: percentile(values, .5), p95: percentile(values, .95) };
        }
        summary.push({ scenario, engine, samples: samples.length, ...timings,
          medianFootprintMiB: percentile(footprints, .5) / 1024 ** 2 });
      }
    }
    const machine = { chip: cpus()[0].model, macOS: execFileSync("sw_vers", ["-productVersion"], { encoding: "utf8" }).trim(),
      displayScale: runs[0].display[1], maximumFramesPerSecond: runs[0].maximumFramesPerSecond };
    console.log(JSON.stringify({ machine, intervalMs, warmup, measured, trials, summary, ...(process.argv.includes("--raw") && { runs }) }, null, 2));
  } finally {
    await server?.close();
    await rm(dir, { recursive: true, force: true });
  }
}

await run();

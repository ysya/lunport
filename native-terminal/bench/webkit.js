import { WTerm } from "@wterm/dom";
import { GhosttyCore } from "@wterm/ghostty";
import wasmPath from "@wterm/ghostty/ghostty-vt.wasm?url";
import "@/index.css";
import "@wterm/dom/css";
import "@/components/records/terminal.css";

async function run() {
  const scenario = new URLSearchParams(location.search).get("scenario");
  const response = await fetch(`/${encodeURIComponent(scenario)}.json`);
  if (!response.ok) throw new Error("Missing benchmark recording");
  const { intervalMs, captures } = await response.json();
  const panes = [];
  for (const { editor, cols, rows, chunks } of captures) {
    const section = document.createElement("section");
    const header = document.createElement("header");
    header.textContent = editor;
    const host = document.createElement("div");
    host.className = "embedded-terminal";
    section.append(header, host);
    document.querySelector("main").append(section);
    const font = Math.min(14, host.clientWidth / (cols * .62), (host.clientHeight - 1) / (rows * 1.35));
    host.style.setProperty("--term-font-size", `${font}px`);
    host.style.setProperty("--term-row-height", `${font * 1.35}px`);
    const core = await GhosttyCore.load({ wasmPath, scrollbackLimit: 8 * 1024 * 1024, imageStorageLimit: 0 });
    const term = new WTerm(host, { core, cols, rows, autoResize: false, cursorBlink: true });
    await term.init();
    panes.push({ term, host, chunks: chunks.map((s) => Uint8Array.from(atob(s), c => c.charCodeAt(0))) });
  }
  await document.fonts.ready;
  const nextFrame = () => new Promise(resolve => requestAnimationFrame(resolve));
  await nextFrame();
  const samples = [];
  const steps = Math.max(...panes.map(pane => pane.chunks.length));
  const epoch = performance.now() + 500;
  let visibleRows;
  for (let step = 0; step < steps; step++) {
    const deadline = epoch + (step + 1) * intervalMs;
    await new Promise(resolve => setTimeout(resolve, Math.max(0, deadline - performance.now())));
    const start = performance.now();
    for (const { term, chunks } of panes) {
      if (step < chunks.length) term.write(chunks[step]);
    }
    // WTerm registers its shared DOM render callback during write, before this one.
    await nextFrame();
    // Include layout for the newly rendered rows before stopping the clock.
    visibleRows = panes.map(({ host }) => {
      const row = host.querySelector(".term-grid > :nth-last-child(1 of .term-row)");
      row.getBoundingClientRect();
      return row;
    });
    const rendererMs = performance.now() - start;
    await nextFrame();
    samples.push({ arrivalMs: start - epoch, rendererMs, nextFrameMs: performance.now() - start });
    for (const [index, { chunks }] of panes.entries()) {
      const expected = `frame-${Math.min(step, chunks.length - 1)}-pane-${index}`;
      const row = visibleRows[index];
      const actual = row.textContent.trimEnd();
      if (actual !== expected) throw new Error(`Expected ${expected}, got ${actual}`);
      if (step === 0) {
        const host = panes[index].host;
        const bounds = host.getBoundingClientRect();
        const rowBounds = row.getBoundingClientRect();
        const cellWidth = parseFloat(getComputedStyle(host).getPropertyValue("--term-cell-width"));
        if (rowBounds.bottom > bounds.bottom + 1 || rowBounds.top < bounds.top ||
            cellWidth * panes[index].term.cols > bounds.width + 1) throw new Error("Terminal grid is clipped");
      }
    }
  }
  return { samples, rows: visibleRows.map(row => row.textContent.trimEnd()) };
}

const report = window.webkit.messageHandlers.result;
run().then(result => report.postMessage(result), error => report.postMessage({ error: String(error) }));

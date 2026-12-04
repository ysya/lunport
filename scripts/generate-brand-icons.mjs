// One vector geometry supplies the interface, favicon, native app and macOS tray icons.
// Run with `node scripts/generate-brand-icons.mjs` with ImageMagick available.
import { readFile, writeFile, mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const root = fileURLToPath(new URL("../", import.meta.url));
const mark = JSON.parse(await readFile(path.join(root, "src/brand/lunport-mark.json"), "utf8"));
const symbol = (colors) => mark.paths.map((d, index) => `<path d="${d}" fill="${colors[index % colors.length]}"/>`).join("");
const svg = (viewBox, body) => `<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="${viewBox}">${body}</svg>\n`;
const app = svg("0 0 100 100", `<defs><linearGradient id="surface" gradientUnits="userSpaceOnUse" x1="15" y1="5" x2="85" y2="100"><stop stop-color="#253658"/><stop offset="1" stop-color="#121D33"/></linearGradient></defs><rect x="3" y="3" width="94" height="94" rx="21" fill="url(#surface)"/><rect x="3.5" y="3.5" width="93" height="93" rx="20.5" fill="none" stroke="#B5CAFF" stroke-opacity=".12"/>${symbol(["#C4D7FF", "#86ADFF"])}`);
const monochrome = svg("16 16 68 68", symbol(["#000"]));
const iconDir = path.join(root, "src-tauri/icons");
const scratch = await mkdtemp(path.join(tmpdir(), "lunport-icons-"));
try {
  await mkdir(iconDir, { recursive: true });
  await writeFile(path.join(root, "public/lunport-icon.svg"), app);
  await writeFile(path.join(iconDir, "tray.svg"), monochrome);
  const source = path.join(root, "public/lunport-icon.svg");
  const tray = path.join(iconDir, "tray.svg");
  function render(input, size, output) {
    execFileSync("magick", ["-background", "none", input, "-resize", `${size}x${size}`, `PNG32:${output}`],
      { cwd: root, stdio: "inherit" });
  }
  const pngs = [
    [32, "32x32.png"], [128, "128x128.png"], [256, "128x128@2x.png"], [512, "icon.png"],
    [50, "StoreLogo.png"], ...[30, 44, 71, 89, 107, 142, 150, 284, 310].map(size => [size, `Square${size}x${size}Logo.png`]),
  ];
  for (const [size, name] of pngs) render(source, size, path.join(iconDir, name));
  execFileSync("magick", ["-background", "none", source, "-define", "icon:auto-resize=256,128,64,48,32,16",
    path.join(iconDir, "icon.ico")], { cwd: root, stdio: "inherit" });

  // ICNS stores the PNG representation of each resolution in a typed chunk.
  const chunks = [];
  for (const [type, size] of [["icp4", 16], ["icp5", 32], ["icp6", 64], ["ic07", 128],
    ["ic08", 256], ["ic09", 512], ["ic10", 1024]]) {
    const file = path.join(scratch, `${type}.png`);
    render(source, size, file);
    const bytes = await readFile(file);
    const chunk = Buffer.alloc(8);
    chunk.write(type);
    chunk.writeUInt32BE(8 + bytes.length, 4);
    chunks.push(chunk, bytes);
  }
  const header = Buffer.alloc(8);
  header.write("icns");
  header.writeUInt32BE(8 + chunks.reduce((length, part) => length + part.length, 0), 4);
  await writeFile(path.join(iconDir, "icon.icns"), Buffer.concat([header, ...chunks]));

  // tray-icon displays at 18 points on macOS.
  render(tray, 36, path.join(iconDir, "tray.png"));
} finally {
  await rm(scratch, { recursive: true, force: true });
}

// Writes the native desktop's icons from the lucide set the web interface already uses, so both desktops draw the same glyphs.
// Each icon becomes native-terminal/assets/icons/<name>.svg, and src/desktop/ui/icons.rs lists them for the binary.
// Run it after changing ICONS: node scripts/native-icons.mjs
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const source = join(root, "node_modules/lucide-react/dist/esm/icons");
const target = join(root, "native-terminal/assets/icons");

// The file name the native interface asks for, and the lucide icon that draws it. The component library asks for some of its own
// glyphs by other names.
const ICONS = {
  "arrow-down": "arrow-down", "arrow-down-to-line": "arrow-down-to-line", "arrow-left": "arrow-left", "arrow-left-right": "arrow-left-right", "arrow-right": "arrow-right",
  "arrow-up": "arrow-up", "arrow-up-right": "arrow-up-right", asterisk: "asterisk", ban: "ban", bell: "bell", bot: "bot", calendar: "calendar", check: "check",
  "chevron-down": "chevron-down", "chevron-left": "chevron-left", "chevron-right": "chevron-right", "chevron-up": "chevron-up",
  "chevrons-up-down": "chevrons-up-down", "circle-alert": "circle-alert", "circle-check": "circle-check", "circle-help": "circle-help", "circle-x": "circle-x",
  clock: "clock", close: "x", cloud: "cloud", command: "command", copy: "copy", "copy-plus": "copy-plus", dash: "minus", database: "database",
  delete: "delete", download: "download", ellipsis: "ellipsis", "ellipsis-vertical": "ellipsis-vertical",
  "external-link": "external-link", eye: "eye", "eye-off": "eye-off", file: "file", "file-text": "file-text", folder: "folder", "folder-cog": "folder-cog",
  "folder-closed": "folder-closed", "folder-open": "folder-open", globe: "globe", hash: "hash", info: "info",
  "key-round": "key-round", link: "link", loader: "loader", "loader-circle": "loader-circle", lock: "lock",
  maximize: "maximize", menu: "menu", minimize: "minimize", minus: "minus", monitor: "monitor", moon: "moon", palette: "palette",
  "panel-bottom": "panel-bottom", "panel-left": "panel-left", "panel-left-close": "panel-left-close",
  "panel-left-open": "panel-left-open", "panel-right": "panel-right", pencil: "pencil", "pencil-line": "pencil-line", play: "play", plus: "plus",
  "refresh-cw": "refresh-cw", "rotate-cw": "rotate-cw", search: "search", server: "server", settings: "settings", "settings-2": "settings-2",
  shield: "shield", "shield-alert": "shield-alert", "shield-check": "shield-check", "sliders-horizontal": "sliders-horizontal", "sort-ascending": "arrow-up-narrow-wide", "sort-descending": "arrow-down-wide-narrow", square: "square",
  "square-terminal": "square-terminal", star: "star", sun: "sun", "sun-moon": "sun-moon", tag: "tag", terminal: "terminal", "trash-2": "trash-2",
  "triangle-alert": "triangle-alert", upload: "upload", user: "user", "window-close": "x", "window-maximize": "square",
  "window-minimize": "minus", "window-restore": "copy", "arrow-down-a-z": "arrow-down-a-z", "folder-input": "folder-input",
  "folder-plus": "folder-plus", "lock-open": "lock-open", library: "library", unplug: "unplug", "maximize-2": "maximize-2",
  "columns-2": "columns-2", "rows-2": "rows-2", "arrow-up-from-line": "arrow-up-from-line",
  "cloud-check": "cloud-check",
  "lock-keyhole": "lock-keyhole",
  "list-collapse": "list-collapse",
  "table-2": "table-2",
  "clock-3": "clock-3",
  type: "type",
  "code": "code",
};

const escaped = value => String(value).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
rmSync(target, { recursive: true, force: true });
mkdirSync(target, { recursive: true });
for (const [name, lucide] of Object.entries(ICONS)) {
  // An icon lucide renamed is a module that only re-exports the current one.
  let file = lucide;
  for (let alias; (alias = /from '\.\/([a-z0-9-]+)\.mjs'/.exec(readFileSync(join(source, file + ".mjs"), "utf8"))) && !alias.input.includes("__iconData");) {
    file = alias[1];
  }
  const { __iconData: icon } = await import(pathToFileURL(join(source, file + ".mjs")).href);
  if (!icon) throw new Error(`lucide has no drawing for ${lucide}.`);
  const shapes = icon.node.map(([tag, attributes]) => {
    const pairs = Object.entries(attributes).filter(([key]) => key !== "key").map(([key, value]) => `${key}="${escaped(value)}"`);
    return `<${tag} ${pairs.join(" ")}/>`;
  });
  writeFileSync(join(target, name + ".svg"),
    `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" ` +
    `stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${shapes.join("")}</svg>\n`);
}
// The product mark, in one colour: the two shapes of the application icon without its tile.
const mark = [...readFileSync(join(root, "public/lunport-icon.svg"), "utf8").matchAll(/<path d="([^"]+)"/g)].map(match => match[1]);
if (mark.length !== 2) throw new Error("The application icon no longer has the mark's two shapes.");
writeFileSync(join(target, "lunport.svg"),
  `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="16 14 68 72">` +
  `<path d="${mark[0]}" fill="currentColor"/><path d="${mark[1]}" fill="currentColor" fill-opacity="0.65"/></svg>\n`);
// The icons are lucide's, under its licence.
copyFileSync(join(root, "node_modules/lucide-react/LICENSE"), join(target, "LICENSE"));
const names = readdirSync(target).filter(file => file.endsWith(".svg")).sort();
writeFileSync(join(root, "native-terminal/src/desktop/ui/icons.rs"),
  "//! The icons the native interface draws, written by scripts/native-icons.mjs. Do not edit by hand.\n" +
  "pub(super) const ICONS: &[(&str, &[u8])] = &[\n" +
  names.map(file => `    ("icons/${file}", include_bytes!("../../../assets/icons/${file}")),\n`).join("") + "];\n");
console.log(`Wrote ${names.length} icons.`);

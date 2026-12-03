import presets from "./color-presets.json";
import type { ResolvedTheme } from "./settings-logic";

/** App surfaces adapted from the credited palettes; see theme-notices.txt. */
export type ColorPalette = Record<
  | "--background" | "--foreground" | "--card" | "--popover"
  | "--muted" | "--muted-foreground" | "--accent"
  | "--primary" | "--primary-foreground" | "--border" | "--input"
  | "--success" | "--destructive" | "--warning" | "--warning-foreground"
  | "--sidebar" | "--sidebar-accent",
  string
>;

export type ColorThemeId = keyof typeof presets;

export const COLOR_THEMES = (Object.keys(presets) as ColorThemeId[]).map((id) => ({
  id, ...presets[id],
} satisfies { id: ColorThemeId; light: ColorPalette; dark: ColorPalette }));

/** Older settings have no palette; unknown imported IDs use the original theme. */
export function getColorTheme(value: unknown) {
  return COLOR_THEMES.find((theme) => theme.id === value) ?? COLOR_THEMES[0];
}

export function applyColorTheme(root: HTMLElement, value: unknown, mode: ResolvedTheme): void {
  const theme = getColorTheme(value);
  root.dataset.colorTheme = theme.id;
  const palette = theme[mode];
  const colors = { ...palette, "--chart-3": palette["--input"], "--chart-4": palette["--border"], "--chart-5": palette["--muted"] };
  for (const [property, color] of Object.entries(colors)) {
    // Let the original CSS remain the fallback, including when returning from a preset.
    if (theme.id === "lunport") root.style.removeProperty(property);
    else root.style.setProperty(property, color);
  }
}

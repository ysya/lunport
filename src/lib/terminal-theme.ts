import type { TerminalThemeColors } from "@wterm/dom";
import { getColorTheme } from "./color-themes";
import type { ResolvedTheme } from "./settings-logic";

export function terminalColors(value: unknown, mode: ResolvedTheme): TerminalThemeColors {
  const theme = getColorTheme(value);
  const colors = theme[mode];
  const rgb = (hex: string) => parseInt(hex.slice(1), 16);
  return { foreground: rgb(colors["--foreground"]), background: rgb(colors["--background"]), cursor: rgb(colors["--primary"]), palette: theme.ansi[mode].map(rgb) };
}

// Read only values the native desktop implements. Leave WebView storage untouched.
(marker, oldKey, oldThemeKey) => {
  if (document.documentElement.dataset.reader !== marker) return { error: true };
  try {
    const raw = localStorage.getItem("lunport-settings") ?? localStorage.getItem(oldKey);
    if (raw === null) {
      const theme = localStorage.getItem(oldThemeKey);
      return { settings: ["light", "dark"].includes(theme) ? { theme } : null };
    }
    if (raw.length > 1024 * 1024) return { error: true };
    const { state, version = 0 } = JSON.parse(raw);
    if (!state || typeof state !== "object" || Array.isArray(state) ||
        !Number.isInteger(version) || version < 0 || version > 1) return { error: true };
    const settings = {};
    if (["system", "light", "dark"].includes(state.theme)) settings.theme = state.theme;
    if (Number.isInteger(state.terminalFontSize) && state.terminalFontSize >= 10 && state.terminalFontSize <= 24) {
      settings.terminalFontSize = state.terminalFontSize;
    }
    if ([13, 14, 15, 16, 17].includes(state.fontSize)) settings.fontSize = state.fontSize;
    for (const key of ["confirmTerminalClose", "terminalCursorBlink", "showHostTags", "trayVisible",
      "closeToTray", "globalHotkey", "newTabConnect"]) {
      if (typeof state[key] === "boolean") settings[key] = state[key];
    }
    if (["lunport", "nord", "dracula", "catppuccin", "tokyo-night", "solarized"].includes(state.colorTheme)) {
      settings.colorTheme = state.colorTheme;
    }
    if (["system", "reduced"].includes(state.motion)) settings.motion = state.motion;
    if (version < 1) {
      settings.terminalId = "lunport";
    } else if (state.terminalId === null || (typeof state.terminalId === "string" && state.terminalId.length <= 128)) {
      settings.terminalId = state.terminalId;
    }
    if (typeof state.autoCheckUpdates === "boolean") settings.autoCheckUpdates = state.autoCheckUpdates;
    if (["stable", "beta"].includes(state.updateChannel)) settings.updateChannel = state.updateChannel;
    return { settings };
  } catch {
    return { error: true };
  }
}

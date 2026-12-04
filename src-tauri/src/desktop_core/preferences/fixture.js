// The smoke command loads this document in an isolated persistent WebView.
(read, marker, oldKey, oldThemeKey) => {
  const probe = () => read(marker, oldKey, oldThemeKey);
  function expect(value, expected) {
    if (JSON.stringify(value) !== JSON.stringify(expected)) throw new Error("Unexpected settings result");
  }
  expect(probe(), { settings: null });
  localStorage.setItem(oldThemeKey, "dark");
  expect(probe(), { settings: { theme: "dark" } });
  localStorage.setItem(oldKey, JSON.stringify({ state: { terminalFontSize: 17 } }));
  expect(probe(), { settings: { terminalFontSize: 17, terminalId: "lunport" } });
  localStorage.setItem("lunport-settings", "invalid");
  expect(probe(), { error: true });
  localStorage.setItem("lunport-settings", JSON.stringify({ version: 2, state: {} }));
  expect(probe(), { error: true });
  const exported = JSON.stringify({ version: 1, state: {
    theme: "light", terminalFontSize: 19, fontSize: 16, confirmTerminalClose: false, terminalId: null, autoCheckUpdates: false, updateChannel: "beta", recentConnections: { "web-1": 1 },
  } });
  localStorage.setItem("lunport-settings", exported);
  const result = probe();
  expect(localStorage.getItem("lunport-settings"), exported);
  return result;
}

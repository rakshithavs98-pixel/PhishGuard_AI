const MENU_ID = "phishguard-scan-selection";
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => chrome.contextMenus.create({ id: MENU_ID, title: "Scan selection with PhishGuard AI", contexts: ["selection"] }));
});
chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID || !info.selectionText) return;
  const { endpoint } = await chrome.storage.sync.get({ endpoint: "" });
  if (!endpoint) {
    await chrome.notifications.create({ type: "basic", iconUrl: "icon128.png", title: "PhishGuard AI not configured", message: "Open extension options and set your deployed app URL." });
    return;
  }
  try {
    const response = await fetch(`${endpoint.replace(/\/$/, "")}/api/scan`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: /^https?:\/\//i.test(String(info.selectionText).trim()) ? "url" : "whatsapp", content: String(info.selectionText).slice(0, 50000) })
    });
    const json = await response.json();
    const result = json.result;
    await chrome.notifications.create({ type: "basic", iconUrl: "icon128.png", title: result ? `PhishGuard: ${result.verdict.toUpperCase()} (${result.risk_score}/100)` : "PhishGuard scan failed", message: result?.simple_summary?.slice(0, 240) || json.error || "Open the extension to retry." });
  } catch {
    await chrome.notifications.create({ type: "basic", iconUrl: "icon128.png", title: "PhishGuard couldn't connect", message: "Check the configured app URL and your connection." });
  }
});

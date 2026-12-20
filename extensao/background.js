const DEFAULT_API = "http://localhost:8000";

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" || !tab.url || !tab.url.startsWith("http")) {
    return;
  }

  try {
    const { apiUrl } = await chrome.storage.sync.get({ apiUrl: DEFAULT_API });
    const resp = await fetch(`${apiUrl}/api/analisar-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url }),
    });
    if (!resp.ok) return;

    const data = await resp.json();
    if (data.score >= 80) {
      chrome.notifications.create({
        type: "basic",
        title: "Pega Raul — Alerta Crítico!",
        message: `Site de alto risco (${data.score}/100): ${data.host}`,
        priority: 2,
      });
    }
  } catch (err) {
    console.warn("[Pega Raul] Falha ao consultar API:", err);
  }
});

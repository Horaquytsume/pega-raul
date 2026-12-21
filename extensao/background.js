const DEFAULT_API = "http://localhost:8000";

// Envie somente a origem: caminhos, parâmetros e fragmentos frequentemente
// carregam tokens, identificadores ou outros dados privados.
function getAnalysisUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
      return null;
    }
    return parsed.origin;
  } catch (_) {
    return null;
  }
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" || !tab.url || !tab.url.startsWith("http")) {
    return;
  }

  const urlForAnalysis = getAnalysisUrl(tab.url);
  if (!urlForAnalysis) return;

  try {
    const { apiUrl } = await chrome.storage.sync.get({ apiUrl: DEFAULT_API });
    const resp = await fetch(`${apiUrl}/api/analisar-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlForAnalysis }),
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

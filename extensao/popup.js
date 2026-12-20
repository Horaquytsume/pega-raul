const input = document.getElementById("api-url");
const statusEl = document.getElementById("status");

chrome.storage.sync.get({ apiUrl: "http://localhost:8000" }, (res) => {
  input.value = res.apiUrl;
});

document.getElementById("salvar").addEventListener("click", () => {
  const apiUrl = input.value.trim().replace(/\/$/, "");
  chrome.storage.sync.set({ apiUrl }, () => {
    statusEl.textContent = "URL salva com sucesso!";
    statusEl.style.color = "#4ade80";
  });
});

// Pega Raul — versão estática para GitHub Pages.
// A API FastAPI não roda no Pages, então a análise de URL e o ranking
// são feitos no navegador com as mesmas regras de backend/analisador_url.py.

const ENCURTADORES = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
  "is.gd", "rb.gy", "shorturl.at", "ow.ly", "linktr.ee",
]);

const TLDS_SUSPEITOS = [
  ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf",
  ".buzz", ".work", ".loan", ".zip", ".mov", ".icu", ".shop",
];

const PALAVRAS_GOLPE = [
  "pix", "resgate", "premio", "bloqueado", "desbloqueio", "atualizacao",
  "validar", "confirmar", "fatura", "boleto", "receita", "gov-br",
  "banco", "itau", "bradesco", "nubank", "caixa", "santander",
  "bb-", "mercado-pago", "correios", "taxa", "urgente", "login",
  "senha", "cartao", "suporte", "atendimento", "promo", "gratis",
];

const STORAGE_KEY = "pega_raul_ranking_v1";

function normalizarUrl(url) {
  url = url.trim();
  if (!/^https?:\/\//i.test(url)) url = "http://" + url;
  return url;
}

function classificarRisco(score) {
  if (score >= 80) return "CRITICO";
  if (score >= 50) return "ALTO";
  if (score >= 25) return "MEDIO";
  return "BAIXO";
}

function analisarUrl(url) {
  const urlNorm = normalizarUrl(url);
  let parsed;
  try {
    parsed = new URL(urlNorm);
  } catch {
    return { erro: "URL inválida." };
  }
  const host = (parsed.hostname || "").toLowerCase();
  const caminho = ((parsed.pathname || "") + "?" + (parsed.search || "")).toLowerCase();

  let score = 0;
  const indicadores = [];

  if (parsed.protocol !== "https:") {
    score += 15;
    indicadores.push("Conexão sem HTTPS");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 35;
    indicadores.push("URL aponta diretamente para endereço IP");
  }
  if (ENCURTADORES.has(host)) {
    score += 25;
    indicadores.push(`Uso de encurtador de link (${host})`);
  }
  for (const tld of TLDS_SUSPEITOS) {
    if (host.endsWith(tld)) {
      score += 20;
      indicadores.push(`Extensão de domínio frequentemente abusada (${tld})`);
      break;
    }
  }
  if ((host.match(/-/g) || []).length >= 3) {
    score += 15;
    indicadores.push("Domínio com excesso de hífens");
  }
  if ((host.match(/\./g) || []).length >= 4) {
    score += 15;
    indicadores.push("Excesso de subdomínios (técnica de mascaramento)");
  }
  if (urlNorm.includes("@")) {
    score += 30;
    indicadores.push("Caractere '@' na URL (tentativa de ofuscação de domínio)");
  }
  if (urlNorm.length > 100) {
    score += 10;
    indicadores.push("URL excessivamente longa");
  }
  const palavras = PALAVRAS_GOLPE.filter((p) => host.includes(p) || caminho.includes(p));
  if (palavras.length) {
    score += Math.min(palavras.length * 12, 40);
    indicadores.push(`Termos típicos de phishing: ${palavras.slice(0, 6).join(", ")}`);
  }

  score = Math.min(score, 100);
  const nivel = classificarRisco(score);
  const resumo =
    `Score ${score}/100 (${nivel}). ` +
    (indicadores.length ? indicadores.join("; ") : "Nenhum indicador crítico detectado.");

  return { origem: "url", alvo: urlNorm, host, score, nivel_risco: nivel, indicadores, resumo };
}

function lerRanking() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
  } catch {
    return [];
  }
}

function salvarNoRanking(item) {
  const lista = lerRanking();
  lista.unshift({ ...item, criado_em: new Date().toLocaleString("pt-BR") });
  localStorage.setItem(STORAGE_KEY, JSON.stringify(lista.slice(0, 50)));
}

function carregarRanking() {
  const tbody = document.getElementById("tabela-ranking");
  const itens = lerRanking();
  if (!itens.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">Nenhuma ameaça registrada ainda.</td></tr>';
    return;
  }
  tbody.innerHTML = itens
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 15)
    .map(
      (item) => `
      <tr>
        <td>${String(item.origem).toUpperCase()}</td>
        <td>${item.alvo}</td>
        <td><strong>${item.score}/100</strong></td>
        <td><span class="pill pill-${item.nivel_risco}">${item.nivel_risco}</span></td>
        <td>${item.criado_em || "-"}</td>
      </tr>`
    )
    .join("");
}

document.getElementById("api-status").textContent = "Modo demo (sem backend)";
document.getElementById("api-status").style.color = "#fbbf24";

document.getElementById("form-url").addEventListener("submit", (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-url");
  const url = document.getElementById("input-url").value.trim();
  box.classList.remove("hidden");
  const data = analisarUrl(url);
  if (data.erro) {
    box.textContent = data.erro;
    return;
  }
  box.textContent = `Nível: ${data.nivel_risco} (${data.score}/100)\nResumo: ${data.resumo}`;
  salvarNoRanking(data);
  carregarRanking();
});

document.getElementById("form-ocr").addEventListener("submit", (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-ocr");
  box.classList.remove("hidden");
  box.textContent =
    "OCR indisponível no GitHub Pages: o processamento de imagens roda no backend FastAPI " +
    "(Tesseract/OpenCV). Use a versão hospedada no Render/Railway ou rode localmente.";
});

document.getElementById("form-denuncia").addEventListener("submit", (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-denuncia");
  box.classList.remove("hidden");
  box.textContent =
    "Central de Denúncias indisponível no GitHub Pages: o registro e a correlação de " +
    "indicadores precisam do backend FastAPI com banco de dados. Use a versão hospedada " +
    "no Render/Railway ou rode localmente.";
});

document.getElementById("btn-atualizar-ranking").addEventListener("click", carregarRanking);

carregarRanking();

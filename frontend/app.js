// Ajuste esta URL para o endereço público do seu backend no Render/Railway
const API_BASE = window.PEGA_RAUL_API || "http://localhost:8000";

async function checarSaude() {
  const el = document.getElementById("api-status");
  try {
    const resp = await fetch(`${API_BASE}/api/health`);
    if (resp.ok) {
      el.textContent = "API Online";
      el.style.color = "#4ade80";
    } else {
      throw new Error();
    }
  } catch {
    el.textContent = "API Offline (verifique API_BASE)";
    el.style.color = "#f87171";
  }
}

function exibirMensagemTabela(tbody, mensagem) {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = 5;
  cell.className = "muted";
  cell.textContent = mensagem;
  row.appendChild(cell);
  tbody.replaceChildren(row);
}

async function carregarRanking() {
  const tbody = document.getElementById("tabela-ranking");
  try {
    const resp = await fetch(`${API_BASE}/api/ranking?limit=15`);
    if (!resp.ok) throw new Error("Ranking indisponível");
    const data = await resp.json();
    if (!data.itens || data.itens.length === 0) {
      exibirMensagemTabela(tbody, "Nenhuma ameaça registrada ainda.");
      return;
    }

    const fragment = document.createDocumentFragment();
    const niveisPermitidos = new Set(["CRITICO", "ALTO", "MEDIO", "BAIXO"]);
    data.itens.forEach((item) => {
      const row = document.createElement("tr");
      const origem = String(item.origem ?? "-").toUpperCase();
      const nivelInformado = String(item.nivel_risco ?? "-");
      const nivelCss = niveisPermitidos.has(nivelInformado) ? nivelInformado : "";
      const valores = [origem, item.alvo ?? "-", null, null, item.criado_em ?? "-"];

      valores.forEach((valor, indice) => {
        const cell = document.createElement("td");
        if (indice === 2) {
          const score = document.createElement("strong");
          score.textContent = `${String(item.score ?? "-")}/100`;
          cell.appendChild(score);
        } else if (indice === 3) {
          const pill = document.createElement("span");
          pill.className = `pill${nivelCss ? ` pill-${nivelCss}` : ""}`;
          pill.textContent = nivelInformado;
          cell.appendChild(pill);
        } else {
          cell.textContent = String(valor);
        }
        row.appendChild(cell);
      });
      fragment.appendChild(row);
    });
    tbody.replaceChildren(fragment);
  } catch {
    exibirMensagemTabela(tbody, "Erro ao carregar ranking da API.");
  }
}

document.getElementById("form-url").addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-url");
  const url = document.getElementById("input-url").value.trim();
  box.classList.remove("hidden");
  box.textContent = "Analisando URL...";

  try {
    const resp = await fetch(`${API_BASE}/api/analisar-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!resp.ok) throw new Error("Análise indisponível");
    const data = await resp.json();
    box.textContent = `Nível: ${data.nivel_risco} (${data.score}/100)\nResumo: ${data.resumo}`;
    carregarRanking();
  } catch {
    box.textContent = "Não foi possível analisar a URL. Tente novamente mais tarde.";
  }
});

document.getElementById("form-ocr").addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-ocr");
  const fileInput = document.getElementById("input-print");
  if (!fileInput.files.length) return;

  box.classList.remove("hidden");
  box.textContent = "Processando imagem com OCR...";

  const formData = new FormData();
  formData.append("arquivo", fileInput.files[0]);

  try {
    const resp = await fetch(`${API_BASE}/api/analisar-print`, {
      method: "POST",
      body: formData,
    });
    if (!resp.ok) {
      box.textContent = "Não foi possível analisar o print. Tente novamente mais tarde.";
      return;
    }
    const data = await resp.json();
    box.textContent =
      `Nível: ${data.nivel_risco} (${data.score}/100)\n` +
      `Chaves Pix: ${(data.chaves_pix || []).join(", ") || "Nenhuma"}\n` +
      `Telefones: ${(data.telefones || []).join(", ") || "Nenhum"}\n` +
      `CNPJs: ${(data.cnpjs || []).join(", ") || "Nenhum"}\n` +
      `URLs: ${(data.urls || []).join(", ") || "Nenhuma"}\n` +
      `SHA-256: ${data.hash_sha256}`;
    carregarRanking();
  } catch {
    box.textContent = "Erro ao enviar print.";
  }
});

document.getElementById("form-denuncia").addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = document.getElementById("resultado-denuncia");
  box.classList.remove("hidden");
  box.textContent = "Registrando denúncia e correlacionando indicadores...";

  const payload = {
    canal_golpe: document.getElementById("den-canal").value,
    valor_prejuizo: parseFloat(document.getElementById("den-valor").value || "0"),
    chave_pix: document.getElementById("den-pix").value,
    cnpj: document.getElementById("den-cnpj").value,
    telefone: document.getElementById("den-tel").value,
    url_suspeita: document.getElementById("den-url").value,
    descricao: document.getElementById("den-desc").value,
    consentimento_lgpd: document.getElementById("den-lgpd").checked,
  };

  try {
    const resp = await fetch(`${API_BASE}/api/denuncias`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) throw new Error("Denúncia não confirmada");
    const data = await resp.json();
    box.textContent =
      `Denúncia registrada!\n` +
      `Protocolo: ${data.protocolo}\n` +
      `Grupo de Correlação: ${data.grupo_correlacao} (${data.total_relatos_no_grupo} relato(s))\n` +
      `Score de Risco: ${data.score_risco}/100\n` +
      `Hash SHA-256: ${data.hash_evidencia}`;
    carregarRanking();
  } catch {
    box.textContent = "Não foi possível confirmar o registro da denúncia. Tente novamente mais tarde.";
  }
});

document.getElementById("btn-atualizar-ranking").addEventListener("click", carregarRanking);

checarSaude();
carregarRanking();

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

async function carregarRanking() {
  const tbody = document.getElementById("tabela-ranking");
  try {
    const resp = await fetch(`${API_BASE}/api/ranking?limit=15`);
    const data = await resp.json();
    if (!data.itens || data.itens.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">Nenhuma ameaça registrada ainda.</td></tr>';
      return;
    }
    tbody.innerHTML = data.itens
      .map(
        (item) => `
      <tr>
        <td>${item.origem.toUpperCase()}</td>
        <td>${item.alvo}</td>
        <td><strong>${item.score}/100</strong></td>
        <td><span class="pill pill-${item.nivel_risco}">${item.nivel_risco}</span></td>
        <td>${item.criado_em || "-"}</td>
      </tr>`
      )
      .join("");
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">Erro ao carregar ranking da API.</td></tr>';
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
    const data = await resp.json();
    box.textContent = `Nível: ${data.nivel_risco} (${data.score}/100)\nResumo: ${data.resumo}`;
    carregarRanking();
  } catch (err) {
    box.textContent = "Erro ao conectar na API: " + err.message;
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
    const data = await resp.json();
    if (!resp.ok) {
      box.textContent = "Erro: " + (data.detail || "Falha no OCR");
      return;
    }
    box.textContent =
      `Nível: ${data.nivel_risco} (${data.score}/100)\n` +
      `Chaves Pix: ${(data.chaves_pix || []).join(", ") || "Nenhuma"}\n` +
      `Telefones: ${(data.telefones || []).join(", ") || "Nenhum"}\n` +
      `CNPJs: ${(data.cnpjs || []).join(", ") || "Nenhum"}\n` +
      `URLs: ${(data.urls || []).join(", ") || "Nenhuma"}\n` +
      `SHA-256: ${data.hash_sha256}`;
    carregarRanking();
  } catch (err) {
    box.textContent = "Erro ao enviar print: " + err.message;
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
    const data = await resp.json();
    box.textContent =
      `Denúncia registrada!\n` +
      `Protocolo: ${data.protocolo}\n` +
      `Grupo de Correlação: ${data.grupo_correlacao} (${data.total_relatos_no_grupo} relato(s))\n` +
      `Score de Risco: ${data.score_risco}/100\n` +
      `Hash SHA-256: ${data.hash_evidencia}`;
    carregarRanking();
  } catch (err) {
    box.textContent = "Erro ao registrar denúncia: " + err.message;
  }
});

document.getElementById("btn-atualizar-ranking").addEventListener("click", carregarRanking);

checarSaude();
carregarRanking();

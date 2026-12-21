const AUTH_SESSION_URL = "/auth/session";
const AUTH_LOGIN_URL = "/auth/login";
const AUTH_LOGOUT_URL = "/auth/logout";
const WEB_API_ROOT = "/web/api";

let isAuthenticated = false;
let loginInProgress = false;

const loginView = document.getElementById("login-view");
const appContent = document.getElementById("app-content");
const loginForm = document.getElementById("form-login");
const passwordInput = document.getElementById("input-password");
const loginButton = document.getElementById("btn-login");
const loginMessage = document.getElementById("login-message");
const logoutButton = document.getElementById("btn-logout");
const apiStatus = document.getElementById("api-status");
const ocrResultBox = document.getElementById("resultado-ocr");
const ocrFileInput = document.getElementById("input-print");

function showLogin(message = "") {
  isAuthenticated = false;
  ocrResultBox.textContent = "";
  ocrResultBox.classList.add("hidden");
  ocrFileInput.value = "";
  appContent.classList.add("hidden");
  loginView.classList.remove("hidden");
  logoutButton.classList.add("hidden");
  apiStatus.textContent = "Entre para continuar";
  loginMessage.textContent = message;
  passwordInput.value = "";
}

function showApp() {
  isAuthenticated = true;
  loginView.classList.add("hidden");
  appContent.classList.remove("hidden");
  logoutButton.classList.remove("hidden");
  loginMessage.textContent = "";
  apiStatus.textContent = "Sessão autenticada";
  checarSaude();
  carregarRanking();
}

async function readSession() {
  try {
    const response = await fetch(AUTH_SESSION_URL);
    if (!response.ok) return false;
    const data = await response.json();
    return data?.authenticated === true;
  } catch {
    return false;
  }
}

async function iniciar() {
  const authenticated = await readSession();
  if (authenticated) {
    showApp();
  } else {
    showLogin("Não foi possível confirmar sua sessão. Entre para continuar.");
  }
}

async function appFetch(path, options = {}) {
  if (!isAuthenticated) return null;
  try {
    const response = await fetch(`${WEB_API_ROOT}${path}`, options);
    if (response.status === 401) {
      showLogin("Sua sessão expirou. Entre novamente para continuar.");
      return null;
    }
    return response;
  } catch {
    throw new Error("Falha de conexão");
  }
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (loginInProgress) return;

  const password = passwordInput.value;
  passwordInput.value = "";
  loginInProgress = true;
  loginButton.disabled = true;
  loginMessage.textContent = "Verificando senha...";

  try {
    const response = await fetch(AUTH_LOGIN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    if (!response.ok) {
      if (response.status === 429) {
        showLogin("Muitas tentativas. Aguarde um pouco antes de tentar novamente.");
        return;
      }
      showLogin("Senha inválida ou acesso indisponível. Tente novamente.");
      return;
    }

    if (await readSession()) {
      showApp();
    } else {
      showLogin("Não foi possível confirmar o acesso. Tente novamente.");
    }
  } catch {
    showLogin("Não foi possível entrar. Verifique a conexão e tente novamente.");
  } finally {
    loginInProgress = false;
    loginButton.disabled = false;
    passwordInput.value = "";
  }
});

logoutButton.addEventListener("click", async () => {
  logoutButton.disabled = true;
  try {
    const response = await fetch(AUTH_LOGOUT_URL, { method: "POST" });
    if (response.ok) {
      showLogin("Você saiu da sua conta.");
    } else if (response.status === 401) {
      showLogin("Sua sessão terminou. Entre novamente para continuar.");
    } else {
      apiStatus.textContent = "Não foi possível sair. Tente novamente.";
    }
  } catch {
    apiStatus.textContent = "Não foi possível sair. Verifique a conexão.";
  } finally {
    logoutButton.disabled = false;
  }
});

async function checarSaude() {
  try {
    const response = await appFetch("/health");
    if (!response || !isAuthenticated) return;
    if (response.ok) {
      apiStatus.textContent = "API Online";
      apiStatus.style.color = "#4ade80";
    } else {
      apiStatus.textContent = "API indisponível";
      apiStatus.style.color = "#f87171";
    }
  } catch {
    if (!isAuthenticated) return;
    apiStatus.textContent = "API indisponível";
    apiStatus.style.color = "#f87171";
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
    const response = await appFetch("/ranking?limit=15");
    if (!response || !isAuthenticated) return;
    if (!response.ok) throw new Error("Ranking indisponível");
    const data = await response.json();
    if (!isAuthenticated) return;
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
    if (isAuthenticated) tbody.replaceChildren(fragment);
  } catch {
    if (isAuthenticated) exibirMensagemTabela(tbody, "Erro ao carregar ranking da API.");
  }
}

document.getElementById("form-url").addEventListener("submit", async (event) => {
  event.preventDefault();
  const box = document.getElementById("resultado-url");
  const url = document.getElementById("input-url").value.trim();
  box.classList.remove("hidden");
  box.textContent = "Analisando URL...";

  try {
    const response = await appFetch("/analisar-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response || !isAuthenticated) return;
    if (!response.ok) throw new Error("Análise indisponível");
    const data = await response.json();
    if (!isAuthenticated) return;
    box.textContent = `Nível: ${data.nivel_risco} (${data.score}/100)\nResumo: ${data.resumo}`;
    carregarRanking();
  } catch {
    if (isAuthenticated) box.textContent = "Não foi possível analisar a URL. Tente novamente mais tarde.";
  }
});

document.getElementById("form-ocr").addEventListener("submit", async (event) => {
  event.preventDefault();
  const box = ocrResultBox;
  const fileInput = ocrFileInput;
  if (!fileInput.files.length) return;

  box.classList.remove("hidden");
  box.textContent = "Processando imagem com OCR...";
  const formData = new FormData();
  formData.append("arquivo", fileInput.files[0]);

  try {
    const response = await appFetch("/analisar-print", { method: "POST", body: formData });
    if (!response || !isAuthenticated) return;
    if (!response.ok) throw new Error("Análise indisponível");
    const data = await response.json();
    if (!isAuthenticated) return;
    box.textContent =
      `Nível: ${data.nivel_risco} (${data.score}/100)\n` +
      `Chaves Pix: ${(data.chaves_pix || []).join(", ") || "Nenhuma"}\n` +
      `Telefones: ${(data.telefones || []).join(", ") || "Nenhum"}\n` +
      `CNPJs: ${(data.cnpjs || []).join(", ") || "Nenhum"}\n` +
      `URLs: ${(data.urls || []).join(", ") || "Nenhuma"}`;
    carregarRanking();
  } catch {
    if (isAuthenticated) box.textContent = "Não foi possível analisar o print. Tente novamente mais tarde.";
  } finally {
    // Release the selected local file once its request is complete.
    fileInput.value = "";
  }
});

document.getElementById("form-denuncia").addEventListener("submit", async (event) => {
  event.preventDefault();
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
    const response = await appFetch("/denuncias", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!response || !isAuthenticated) return;
    if (!response.ok) throw new Error("Denúncia não confirmada");
    const data = await response.json();
    if (!isAuthenticated) return;
    box.textContent =
      `Denúncia registrada!\n` +
      `Protocolo: ${data.protocolo}\n` +
      `Grupo de Correlação: ${data.grupo_correlacao} (${data.total_relatos_no_grupo} relato(s))\n` +
      `Score de Risco: ${data.score_risco}/100\n` +
      `Hash SHA-256: ${data.hash_evidencia}`;
    carregarRanking();
  } catch {
    if (isAuthenticated) box.textContent = "Não foi possível confirmar o registro da denúncia. Tente novamente mais tarde.";
  }
});

document.getElementById("btn-atualizar-ranking").addEventListener("click", carregarRanking);
iniciar();

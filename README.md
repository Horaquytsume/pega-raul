# Pega Raul — Ecossistema Antifraude

> **Atenção: não publicar em produção.** Revisão inicial detectou ausência de autenticação, exposição de dados de denúncias, renderização insegura de dados no frontend e uploads sem limite. Os agentes não iniciam automaticamente e o serviço gratuito do Render não oferece disco persistente. Corrija e teste esses pontos antes de conectar dados reais ou expor a API. O código abaixo é uma cópia inicial, não uma implantação validada.

Sistema completo para detecção de golpes digitais, leitura de prints com OCR, monitoramento autônomo, alertas proativos, central de denúncias com Boletim de Ocorrência Unificado e extensão de navegador (Manifest V3).

## Estrutura do Projeto

```text
pega-raul/
├── backend/
│   ├── api.py                 # API FastAPI unificada
│   ├── database.py            # Persistência SQLite (analisador_links.db)
│   ├── analisador_url.py      # Motor de análise de URLs e phishing
│   ├── processador_ocr.py     # OCR de prints (Pix, CPF/CNPJ, telefones, URLs)
│   ├── agente_alertas.py      # Robô de webhooks (Discord, Telegram, Slack)
│   ├── agente_mineracao.py    # Robô autônomo de coleta de feeds suspeitos
│   ├── central_denuncias.py   # Denúncias, hash SHA-256, LGPD e B.O. unificado
│   └── monitor_ranking.py     # Monitor de ranking no terminal
├── frontend/
│   ├── index.html             # Interface web dark minimalista
│   ├── style.css
│   └── app.js
├── extensao/                  # Extensão Chrome/Edge (Manifest V3)
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   └── popup.js
├── Dockerfile                 # Inclui tesseract-ocr + pacote português (por)
├── render.yaml                # Deploy automatizado no Render
├── requirements.txt
└── .env.example
```

## Como Rodar Localmente

```bash
pip install -r requirements.txt
cp .env.example .env

# 1. Subir a API
uvicorn api:app --app-dir backend --host 0.0.0.0 --port 8000 --reload

# 2. Robô de alertas (em outro terminal)
python3 backend/agente_alertas.py --dry-run --once

# 3. Robô de mineração (em outro terminal)
python3 backend/agente_mineracao.py --once

# 4. Monitor de ranking
python3 backend/monitor_ranking.py --once --limit 10
```

## Deploy Automatizado (GitHub + Render/Railway + Vercel)

1. Suba esta pasta para um repositório no GitHub.
2. Conecte o repositório no **Render** ou **Railway** usando o `Dockerfile` (que já instala o Tesseract OCR em português).
3. Configure um volume persistente apontando para `/app/data` e defina `DB_PATH=/app/data/analisador_links.db`.
4. Adicione as variáveis de ambiente (`DISCORD_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SLACK_WEBHOOK_URL`).
5. Publique a pasta `frontend/` no **Vercel**, **Netlify** ou **GitHub Pages** e atualize `API_BASE` em `frontend/app.js` com a URL pública da API.

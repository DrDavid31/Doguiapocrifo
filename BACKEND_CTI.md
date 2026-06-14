# Backend CTI FastAPI

Este backend agrega las funciones pedidas para un servidor online:

- Generacion dnstwist-like de dominios sospechosos.
- Analisis DNS, IP, ASN, hosting, RDAP/WHOIS, TLS y HTTP.
- Deteccion de formularios, links externos, redirecciones, titulo y HTTPS.
- Captura de HTML y screenshot con Playwright.
- Cruce contra lista local tipo Phishing.Database.
- Consulta publica opcional a urlscan.io.
- Score automatico de riesgo.
- Reporte CTI automatico.
- SQLite para historico y evidencia.
- Endpoints FastAPI.
- Monitoreo Certificate Transparency via `crt.sh`.
- Reputacion multi-fuente: URLhaus, Phishing.Database local, urlscan.io publico y adaptadores con API key para Google Safe Browsing, VirusTotal y AbuseIPDB.
- Agrupacion por campanas usando infraestructura, TLS, titulo, favicon y hashes.
- Favicon mmh3, campos sensibles, keywords por sector y evidencia JSON forense.
- Paquetes de takedown, alertas y export CTI/SIEM.
- Fase 3 DRP: Intel Owl, trustlists, Tranco, phishing kit rules/YARA opcional, hash visual, SPF/DMARC/MX, revision manual y cadena de custodia.

## Endpoints

- `POST /scan/domain`
- `GET /scan/results`
- `GET /scan/result/{id}`
- `GET /report/{id}`
- `POST /feeds/phishing`
- `POST /ct/monitor`
- `GET /reputation`
- `POST /clients`
- `POST /clients/{id}/keywords`
- `GET /clients`
- `POST /trustlists`
- `GET /email-security`
- `POST /intel-owl/enrich`
- `GET /classifier/{id}`
- `POST /review/{id}`
- `POST /monitor/start`
- `GET /monitor/status`
- `POST /monitor/stop/{id}`
- `GET /alerts`
- `POST /alerts/send`
- `GET /campaigns`
- `GET /campaigns/{id}`
- `GET /takedown/{id}`
- `GET /report/{id}/executive`
- `POST /ioc/export`
- `POST /false-positive/{id}`
- `GET /dashboard/summary`
- `GET /phase3/summary`
- `GET /health`

## Ejecutar local

```bash
cd dogui-awareness
python -m venv .venv
.venv\Scripts\activate
pip install -r backend/requirements.txt
playwright install chromium
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Abre la plataforma y usa esta URL de API:

```text
http://127.0.0.1:8000
```

## Ejecutar con Docker completo

```bash
docker build -f Dockerfile.full -t dogui-awareness-cti .
docker run --rm -p 8000:8000 dogui-awareness-cti
```

Luego abre:

```text
http://127.0.0.1:8000
```

## GitHub Pages + API externa

GitHub Pages solo sirve archivos estaticos. Para que DNS, HTTP, screenshots, SQLite y reportes CTI funcionen, despliega el backend en un servidor como Render, Railway, VPS o Docker.

Despues pega la URL del backend en la seccion `Backend CTI FastAPI` de la plataforma publicada en:

```text
https://drdavid31.github.io/Doguiapocrifo/
```

## Monitoreo programado

`POST /monitor/start` crea un monitor y lo ejecuta en segundo plano dentro del proceso FastAPI. Sirve para pruebas y despliegues simples. En produccion critica conviene usar un worker persistente, cron externo o scheduler del proveedor para reintentar aunque el hosting reinicie el contenedor.

## Variables opcionales

```text
GOOGLE_SAFE_BROWSING_KEY=
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
SLACK_WEBHOOK_URL=
TEAMS_WEBHOOK_URL=
WHATSAPP_WEBHOOK_URL=
SMTP_HOST=
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
ALERT_EMAIL_TO=
ALERT_EMAIL_FROM=
MISP_URL=
MISP_API_KEY=
OPENCTI_URL=
OPENCTI_TOKEN=
INTEL_OWL_URL=
INTEL_OWL_TOKEN=
INTEL_OWL_ANALYZE_PATH=/api/analyze_observable
INTEL_OWL_ANALYZERS=[]
DOGUI_AI_CLASSIFIER_URL=
YARA_RULES_DIR=
DOGUI_ANALYST=system
DOGUI_AUTO_ALERTS=false
```

Archivos opcionales en `backend/data`:

- `trusted_domains.txt`: allowlist local tipo MISP warninglists para reducir falsos positivos.
- `tranco.csv`: ranking Tranco en formato `rank,domain` para reputacion publica.
- `phishing_indicators.txt`: feed local tipo Phishing.Database.

## Fases cubiertas

- Fase 1: dnstwist-like, DNS/HTTP, Playwright screenshots, score, CTI report y dashboard basico.
- Fase 2: CT logs, URLhaus, Phishing.Database, urlscan.io, Safe Browsing/VirusTotal/AbuseIPDB con API key, alertas.
- Fase 3: Intel Owl, MISP warninglists/local trustlists, Tranco, favicon hash, pHash/aHash/dHash, SPF/DMARC/MX, phishing kits/YARA opcional, campanas, takedown, Wazuh y export STIX/MISP/OpenCTI/Elastic/Sentinel.
- Fase 4 base: clientes, estados de caso, falsos positivos, dashboard ejecutivo y monitoreo en segundo plano.

## Seguridad

El backend no explota vulnerabilidades, no hace fuerza bruta, no envia credenciales y no interactua con formularios. Solo realiza analisis OSINT pasivo, HTTP GET controlado, screenshot, HTML y metadatos tecnicos. Tambien evita analizar objetivos que resuelvan a IPs privadas, loopback, link-local, multicast o reservadas.

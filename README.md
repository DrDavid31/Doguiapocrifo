# DOGUI Awareness

Plataforma estatica de concientizacion en ciberseguridad para empresas. Incluye planes comerciales, catalogo de cursos, evaluacion rapida, simulaciones de phishing para Enterprise, reporte ejecutivo, exportacion/importacion de datos y reconocimiento PDF.

Incluye dos modos:

- GitHub Pages: plataforma estatica funcional con inteligencia local en navegador.
- Servidor CTI completo: FastAPI + SQLite + Playwright para DNS/HTTP/TLS/WHOIS/ASN, screenshots, evidencia y reportes.
- Fase 2/Fase 3 CTI/DRP: Certificate Transparency, reputacion multi-fuente, Intel Owl, Tranco, trustlists, email security, campanas, alertas, takedown, export STIX/MISP/OpenCTI/SIEM/Wazuh y perfiles de cliente.

## Sitio y repositorio

- Sitio: <https://drdavid31.github.io/Doguiapocrifo/>
- Repositorio: <https://github.com/drdavid31/Doguiapocrifo>

## Subir a GitHub

Lee [COMO_SUBIR_A_GITHUB.md](COMO_SUBIR_A_GITHUB.md) para publicar este proyecto en `DrDavid31/Doguiapocrifo` y activar GitHub Pages.

## Demo local

Puedes abrir `index.html` directamente en el navegador. Para probarla igual que en un hosting estatico:

```bash
npm run serve
```

Luego abre `http://localhost:4173`.

> Si no quieres usar npm, cualquier servidor estatico funciona, por ejemplo `python -m http.server 4173`.

## Backend CTI completo

Lee [BACKEND_CTI.md](BACKEND_CTI.md) para ejecutar el backend FastAPI con SQLite, Playwright, screenshots, score de riesgo y reportes CTI.

Despues de instalar `backend/requirements.txt`, tambien puedes levantar la API con:

```bash
npm run api
```

## Publicar en GitHub Pages

1. Crea un repositorio en GitHub.
2. Sube todo el contenido de esta carpeta.
3. En `Settings > Pages`, selecciona `GitHub Actions` como fuente.
4. Haz push a la rama `main`.
5. El workflow `.github/workflows/pages.yml` publicara el sitio automaticamente.

Tambien puedes usar `Deploy from a branch` y seleccionar la rama `main` con carpeta `/root`.

Para este proyecto, el remoto recomendado es:

```bash
git remote add origin https://github.com/drdavid31/Doguiapocrifo.git
```

## Publicar en servidor online

La app no requiere backend ni base de datos. Sirve estos archivos como sitio estatico con HTTPS.

Opciones incluidas:

- `netlify.toml` para Netlify.
- `vercel.json` para Vercel.
- `Dockerfile` + `nginx.conf` para un VPS, Render, Railway o cualquier plataforma con contenedores.
- `Dockerfile.full` + `backend/` para ejecutar la plataforma completa con API CTI.

### Docker

```bash
docker build -t dogui-awareness .
docker run --rm -p 8080:80 dogui-awareness
```

Luego abre `http://localhost:8080`.

## Funciones principales

- Seleccion de plan Basico, Profesional o Enterprise.
- Catalogo de cursos por audiencia.
- Asignacion de empresa, empleado, area y curso.
- Evaluacion rapida con aprobacion al 80%.
- Reconocimiento PDF al aprobar.
- Simulaciones de phishing en plan Enterprise.
- Reporte ejecutivo mensual en pantalla y PDF.
- Copia de resumen ejecutivo al portapapeles.
- Exportacion/importacion de estado en JSON.
- Inteligencia defensiva de dominios y phishing:
  - Busqueda universal por marca, dominio, persona, campana, correo o keywords libres.
  - Generacion de variantes tipo typosquatting/homograph/doppelganger/bitsquatting.
  - Score de riesgo por dominio o URL.
  - Analisis de intencion de marca y credenciales.
  - Importacion de listas TXT/CSV compatibles con feeds tipo Phishing.Database.
  - Exportacion CSV de resultados.
  - Conexion opcional a backend CTI para CT logs, reputacion multi-fuente, Intel Owl, Tranco, trustlists, campanas, alertas, email security, revision manual y takedown.

## Datos y privacidad

Los datos de la demo se guardan en `localStorage` del navegador. La app no envia informacion a ningun servidor. Si vas a usar datos reales, revisa primero politicas internas, privacidad y retencion de informacion.

## Inteligencia OSINT

La seccion `Inteligencia` adapta ideas de proyectos defensivos conocidos sin copiar sus pipelines completos:

- `dnstwist`: generacion de permutaciones de dominio, homograph, typo y exportacion.
- `openSquat`: vigilancia de marcas, similitud y dominios doppelganger.
- `domainthreat`: monitoreo de keywords, TLDs y scoring operativo.
- `PhishIntention`: inferencia ligera de intencion de marca y credenciales usando URL/HTML/texto.
- `Phishing.Database`: importacion/cruce local de dominios o URLs en texto plano.
- `Intel Owl`: enriquecimiento centralizado opcional por API para dominios, URLs, IPs y hashes.
- `MISP warninglists` / `Tranco`: reduccion de falsos positivos y reputacion publica con archivos locales.
- `checkdmarc`: validacion defensiva inspirada en SPF, DMARC y MX usando consultas DNS pasivas.

Puedes investigar cualquier objetivo autorizado: una marca, un dominio, una institucion, una persona, una campana, un correo o una lista de palabras clave. En GitHub Pages todo corre en el navegador. No hace DNS lookups, scraping, screenshots remotos ni consultas a VirusTotal. Para produccion avanzada puedes conectar un backend propio y usar esas herramientas completas como jobs programados.

## Estructura

```text
dogui-awareness/
  .github/workflows/pages.yml
  assets/
    awareness-dashboard.png
    favicon.svg
  404.html
  app.js
  backend/
    main.py
    requirements.txt
  BACKEND_CTI.md
  COMO_SUBIR_A_GITHUB.md
  Dockerfile
  Dockerfile.full
  index.html
  INTELIGENCIA_OSINT.md
  netlify.toml
  nginx.conf
  package.json
  README.md
  SECURITY.md
  site.webmanifest
  styles.css
  vercel.json
```

## Checklist antes de produccion

- Configurar dominio y HTTPS.
- Revisar textos comerciales, precios y contacto.
- Probar PDF de reporte y reconocimiento.
- Probar exportar/importar JSON.
- Validar que no se suban datos reales al repositorio.

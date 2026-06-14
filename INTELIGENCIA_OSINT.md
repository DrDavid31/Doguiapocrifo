# Inteligencia OSINT integrada

La plataforma incorpora un modulo defensivo, estatico y local para awareness, monitoreo preliminar y triage. El objetivo no esta limitado a una institucion especifica: acepta marcas, dominios, personas, campanas, correos, productos, organizaciones o keywords libres.

## Fuentes de inspiracion

- dnstwist: <https://github.com/elceef/dnstwist>
- openSquat: <https://github.com/atenreiro/opensquat>
- domainthreat: <https://github.com/PAST2212/domainthreat>
- PhishIntention: <https://github.com/lindsey98/PhishIntention>
- Phishing.Database: <https://github.com/Phishing-Database/Phishing.Database>

## Que se adapto

- Busqueda universal:
  - marca u organizacion
  - dominio
  - persona o ejecutivo
  - campana o evento
  - correo o identidad
  - keywords libres
- Generacion de variantes de dominio:
  - omision
  - repeticion
  - transposicion
  - sustituciones visuales
  - hyphenation
  - keywords sensibles
  - doppelganger
  - bitsquatting simple
- Score de riesgo local:
  - similitud Levenshtein
  - TLD vigilado
  - guiones y digitos
  - terminos de acceso
  - IDN/punycode
  - coincidencia en listas cargadas
- Analisis de URL/HTML:
  - intencion de marca
  - intencion de credenciales
  - formulario o campo password
  - dominio similar o marca fuera del dominio oficial
- Compatibilidad con listas:
  - dominios en texto plano
  - URLs completas
  - CSV simple
  - archivos tipo `phishing-domains-ACTIVE.txt` o `phishing-links-ACTIVE.txt`

## Limites

En GitHub Pages el modulo local no ejecuta DNS lookups, CT logs, crawling, scraping, screenshot similarity, OCR ni modelos de vision. Para servidor online, el proyecto incluye `backend/main.py` con FastAPI, SQLite, DNS, HTTP, TLS, RDAP/WHOIS, screenshots con Playwright, evidencia HTML y reportes CTI.

El backend no reemplaza las herramientas originales completas, pero deja la plataforma lista para operar de forma funcional y extenderse con jobs programados, Phishing.Database real, urlscan.io, MISP/OpenCTI, SpiderFoot o theHarvester.

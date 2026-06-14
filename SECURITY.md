# Politica de seguridad

DOGUI Awareness es una aplicacion estatica: no procesa pagos, no autentica usuarios y no envia datos a un backend.

## Datos locales

La informacion de la demo se guarda en `localStorage` del navegador. Si se usa con datos reales, valida primero los requisitos legales y operativos de la empresa.

## Reporte de vulnerabilidades

Si encuentras un problema de seguridad, abre un issue privado o contacta al responsable del repositorio antes de publicarlo.

## Recomendaciones para produccion

- Publica la app solo por HTTPS.
- Activa headers de seguridad en el hosting.
- Usa datos anonimizados para demos publicas.
- No subas archivos `.env`, credenciales ni reportes reales al repositorio.
- No subas tokens de Intel Owl, MISP, OpenCTI, VirusTotal, Google Safe Browsing, AbuseIPDB, Telegram, SMTP ni webhooks.
- No publiques evidencia real, screenshots de phishing, HTML capturado, `dogui_cti.sqlite3`, `tranco.csv` privado o trustlists de cliente si contienen informacion sensible.
- Usa la inteligencia de dominios solo para monitoreo defensivo de marcas, clientes o dominios autorizados.
- Las listas importadas se procesan en el navegador y pueden quedar temporalmente guardadas en `localStorage`.
- El backend CTI evita analizar IPs privadas, loopback, link-local, multicast o reservadas para reducir riesgo de SSRF.
- No habilites screenshots masivos sin limites operativos; usa limites bajos y dominios autorizados.

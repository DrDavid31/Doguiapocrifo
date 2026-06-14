from __future__ import annotations

import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import sqlite3
import ssl
import threading
import time
import uuid
from email.message import EmailMessage
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = Path(os.getenv("DOGUI_DATA_DIR", ROOT_DIR / "backend" / "data"))
EVIDENCE_DIR = DATA_DIR / "evidence"
DB_PATH = DATA_DIR / "dogui_cti.sqlite3"
PHISHING_FEED_PATH = DATA_DIR / "phishing_indicators.txt"
TRUSTLIST_PATH = DATA_DIR / "trusted_domains.txt"
TRANCO_PATH = DATA_DIR / "tranco.csv"
SCANNER_VERSION = "1.3.0"
USER_AGENT = "DOGUI-Awareness-CTI/1.0 (+passive-osint)"
DEFAULT_TLDS = ["com", "mx", "net", "org", "online", "site", "app", "co", "info"]
SENSITIVE_TERMS = ("login", "secure", "seguridad", "verify", "verificacion", "account", "cuenta", "soporte", "portal", "mail")
SENSITIVE_FIELDS = (
    "usuario", "user", "username", "contrasena", "password", "passwd", "email", "correo",
    "telefono", "phone", "curp", "rfc", "nss", "tarjeta", "card", "cvv", "token",
    "sms", "codigo", "bancarios", "cuenta", "nip"
)
SECTOR_KEYWORDS = {
    "gobierno": ["ine", "curp", "rfc", "bienestar", "sat", "cfe", "imss", "issste", "sep", "tramite", "apoyo", "beca", "pension"],
    "financiero": ["banco", "tarjeta", "token", "cuenta", "transferencia", "bloqueo", "verificacion", "acceso"],
    "retail": ["promocion", "descuento", "premio", "cupon", "envio", "rastreo"],
}
TRUSTED_DOMAIN_SUFFIXES = (
    "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windows.net", "azure.com",
    "office.com", "live.com", "outlook.com", "cloudflare.com", "cloudfront.net", "amazonaws.com",
    "github.com", "github.io", "githubusercontent.com", "akamaihd.net", "fastly.net", "netlify.app",
    "vercel.app", "firebaseapp.com", "apple.com", "icloud.com", "mozilla.org", "wikipedia.org",
)
TRUSTED_HOSTING_TERMS = (
    "google", "microsoft", "cloudflare", "amazon", "aws", "azure", "github", "akamai", "fastly",
    "vercel", "netlify", "digitalocean", "oracle", "ibm", "linode", "ovh",
)
FREE_EMAIL_PROVIDERS = ("gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me")
PHISHING_KIT_PATTERNS = {
    "credential_capture": [r"name=[\"']?(?:password|passwd|contrasena)", r"document\.cookie", r"localStorage\.getItem", r"fetch\([^)]*password"],
    "fake_login_routes": [r"/(?:login|signin|acceso|verify|verification|seguridad|account)[/_-]?", r"(?:validar|verificar|bloqueo|token|sms)"],
    "kit_files": [r"(?:send|mailer|result|panel|admin|gate|grabber|telegram|bot)\.php", r"(?:config|settings)\.php"],
    "brand_impersonation": [r"(?:actualiza|reactiva|bloqueada|suspendida|validacion|verificacion).{0,80}(?:cuenta|tarjeta|usuario)"],
}
CASE_STATUSES = {
    "Nuevo",
    "En analisis",
    "Confirmado",
    "Confirmado phishing",
    "Reportado",
    "En takedown",
    "Dado de baja",
    "Reaparecio",
    "Falso positivo",
    "Sospechoso",
    "Pendiente",
    "Pendiente de analisis",
    "Sitio legitimo",
}
MONITOR_THREADS: dict[str, threading.Thread] = {}
MONITOR_STOP_FLAGS: dict[str, threading.Event] = {}


app = FastAPI(
    title="DOGUI Awareness CTI API",
    version=SCANNER_VERSION,
    description="API defensiva para typosquatting, DRP, evidencia, enriquecimiento y reportes CTI.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("DOGUI_ALLOWED_ORIGINS", "*").split(","),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class DomainScanRequest(BaseModel):
    legit_domain: str = Field(..., min_length=2, max_length=253)
    keywords: list[str] = Field(default_factory=list, max_length=40)
    tlds: list[str] = Field(default_factory=lambda: DEFAULT_TLDS, max_length=30)
    limit: int = Field(default=12, ge=1, le=50)
    take_screenshots: bool = False
    use_urlscan: bool = False


class ImportFeedRequest(BaseModel):
    indicators: str = Field(..., max_length=2_000_000)


class ClientRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=180)
    domains: list[str] = Field(default_factory=list, max_length=40)
    brands: list[str] = Field(default_factory=list, max_length=80)
    keywords: list[str] = Field(default_factory=list, max_length=200)
    official_emails: list[str] = Field(default_factory=list, max_length=80)
    sectors: list[str] = Field(default_factory=list, max_length=20)
    allowed_domains: list[str] = Field(default_factory=list, max_length=200)
    blocked_domains: list[str] = Field(default_factory=list, max_length=200)
    sensitivity_level: str = Field(default="normal", max_length=30)
    monitor_frequency: str = Field(default="daily", max_length=30)
    logos: list[str] = Field(default_factory=list, max_length=20)


class ClientKeywordsRequest(BaseModel):
    keywords: list[str] = Field(..., min_length=1, max_length=300)


class CTMonitorRequest(BaseModel):
    keywords: list[str] = Field(..., min_length=1, max_length=100)
    limit: int = Field(default=50, ge=1, le=200)


class MonitorStartRequest(BaseModel):
    client_id: str | None = None
    legit_domain: str | None = None
    keywords: list[str] = Field(default_factory=list, max_length=100)
    interval_minutes: int = Field(default=60, ge=15, le=10080)
    limit: int = Field(default=10, ge=1, le=50)
    take_screenshots: bool = False


class IOCExportRequest(BaseModel):
    format: str = Field(default="json", pattern="^(csv|json|stix|misp|opencti|elastic|sentinel|wazuh)$")
    result_ids: list[str] = Field(default_factory=list, max_length=500)
    confirmed_only: bool = False
    push: bool = False


class TrustListRequest(BaseModel):
    domains: list[str] = Field(default_factory=list, max_length=2000)
    replace: bool = False


class ReviewRequest(BaseModel):
    analyst: str = Field(default="", max_length=120)
    comments: str = Field(default="", max_length=4000)
    status: str = Field(default="Sospechoso", max_length=60)
    requires_takedown: bool = False
    client_notified: bool = False
    closed_at: str | None = Field(default=None, max_length=80)


class IntelOwlEnrichRequest(BaseModel):
    result_id: str | None = None
    observable: str | None = Field(default=None, max_length=600)
    observable_type: str = Field(default="domain", max_length=40)


class FalsePositiveRequest(BaseModel):
    status: str = Field(default="Falso positivo", max_length=40)
    note: str = Field(default="", max_length=1000)


class AlertRequest(BaseModel):
    result_id: str
    channels: list[str] = Field(default_factory=lambda: ["telegram", "email", "slack", "teams", "whatsapp"], max_length=10)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower()
    raw = re.sub(r"^\|\|", "", raw)
    if "://" not in raw:
        raw = raw.split("/")[0].split("^")[0]
        raw = f"https://{raw}"
    try:
        hostname = urlparse(raw).hostname or ""
    except ValueError:
        hostname = ""
    hostname = hostname.removeprefix("www.").rstrip(".")
    return hostname if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]{2,63}", hostname) else ""


def base_label(domain: str) -> str:
    return (domain or "").split(".")[0]


def clean_tld(value: str) -> str:
    return re.sub(r"[^a-z0-9-]", "", (value or "").lower().lstrip("."))


def sanitize_label(value: str) -> str:
    label = re.sub(r"[^a-z0-9-]", "", (value or "").lower())
    label = re.sub(r"-{2,}", "-", label).strip("-")
    return label[:63]


def levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, lc in enumerate(left, 1):
        current = [i]
        for j, rc in enumerate(right, 1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (0 if lc == rc else 1),
                )
            )
        previous = current
    return previous[-1]


def generate_variants(domain: str, keywords: list[str], tlds: list[str], limit: int) -> list[dict[str, str]]:
    normalized = normalize_domain(domain)
    if not normalized:
        raise HTTPException(status_code=400, detail="Dominio legitimo invalido.")
    label = base_label(normalized)
    clean_tlds = [clean_tld(tld) for tld in tlds if clean_tld(tld)][:20] or DEFAULT_TLDS
    replacements = {"a": ["4"], "b": ["8"], "e": ["3"], "g": ["9"], "i": ["1"], "l": ["1"], "o": ["0"], "s": ["5"], "m": ["rn"]}
    affixes = ["login", "secure", "seguridad", "verify", "soporte", "account", "portal", "mail"]
    candidates: dict[str, str] = {}

    def add(candidate_label: str, similarity: str) -> None:
        clean = sanitize_label(candidate_label)
        if not clean or clean == label:
            return
        for tld in clean_tlds:
            candidate = f"{clean}.{tld}"
            candidates.setdefault(candidate, similarity)
            if len(candidates) >= limit * 12:
                return

    for index, character in enumerate(label):
        if len(label) > 4:
            add(label[:index] + label[index + 1 :], "omision")
        add(label[:index] + character + label[index:], "repeticion")
        if index < len(label) - 1:
            add(label[:index] + label[index + 1] + character + label[index + 2 :], "transposicion")
        for replacement in replacements.get(character, []):
            add(label[:index] + replacement + label[index + 1 :], "homoglyph")

    for index in range(2, min(len(label), 10)):
        add(label[:index] + "-" + label[index:], "hyphenation")

    for term in affixes:
        add(f"{label}-{term}", "keyword phishing")
        add(f"{term}-{label}", "keyword phishing")
        add(f"{label}{term}", "doppelganger")

    for keyword in keywords:
        clean_keyword = sanitize_label(keyword.replace(" ", ""))
        if clean_keyword and clean_keyword != label:
            add(clean_keyword, "keyword")
            add(f"{clean_keyword}-{label}", "doppelganger")
            add(f"{label}-{clean_keyword}", "doppelganger")

    return [{"domain": key, "similarity_type": value} for key, value in list(candidates.items())[:limit]]


def ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
              id TEXT PRIMARY KEY,
              legit_domain TEXT NOT NULL,
              created_at TEXT NOT NULL,
              total INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
              id TEXT PRIMARY KEY,
              scan_id TEXT NOT NULL,
              dominio_legitimo TEXT NOT NULL,
              dominio_sospechoso TEXT NOT NULL,
              tipo_similitud TEXT,
              ip TEXT,
              asn TEXT,
              hosting TEXT,
              whois_creation_date TEXT,
              tls_issuer TEXT,
              tls_not_before TEXT,
              tls_not_after TEXT,
              tls_recent INTEGER,
              http_status INTEGER,
              https INTEGER,
              titulo TEXT,
              formularios_detectados INTEGER,
              links_externos INTEGER,
              redirecciones TEXT,
              final_url TEXT,
              screenshot_path TEXT,
              html_path TEXT,
              html_hash TEXT,
              phishing_feed_match INTEGER,
              active INTEGER,
              urlscan_summary TEXT,
              risk_score INTEGER,
              risk_level TEXT,
              cti_report TEXT,
              fecha_analisis TEXT NOT NULL
            )
            """
        )
        for column, definition in {
            "client_id": "TEXT",
            "case_status": "TEXT DEFAULT 'Nuevo'",
            "classification": "TEXT DEFAULT 'Pendiente'",
            "confidence_score": "INTEGER DEFAULT 0",
            "impact_score": "INTEGER DEFAULT 0",
            "exposure_score": "INTEGER DEFAULT 0",
            "urgency_score": "INTEGER DEFAULT 0",
            "sensitive_fields": "TEXT",
            "sector_keywords": "TEXT",
            "favicon_path": "TEXT",
            "favicon_hash_mmh3": "INTEGER",
            "screenshot_hash": "TEXT",
            "headers_json_path": "TEXT",
            "dns_json_path": "TEXT",
            "tls_json_path": "TEXT",
            "whois_json_path": "TEXT",
            "evidence_json_path": "TEXT",
            "reputation_json": "TEXT",
            "campaign_key": "TEXT",
            "campaign_id": "TEXT",
            "nameservers": "TEXT",
            "ga_ids": "TEXT",
            "url_structure": "TEXT",
            "registrar": "TEXT",
            "executive_report": "TEXT",
            "takedown_text": "TEXT",
            "first_seen": "TEXT",
            "last_seen": "TEXT",
            "intel_owl_json": "TEXT",
            "trust_signals": "TEXT",
            "domain_reputation_json": "TEXT",
            "phishing_kit_json": "TEXT",
            "visual_hash_json": "TEXT",
            "favicon_sha256": "TEXT",
            "email_security_json": "TEXT",
            "custody_json_path": "TEXT",
            "evidence_json_hash": "TEXT",
            "scanner_version": "TEXT",
            "case_id": "TEXT",
            "analyst": "TEXT",
            "analyst_comments": "TEXT",
            "requires_takedown": "INTEGER DEFAULT 0",
            "client_notified": "INTEGER DEFAULT 0",
            "closed_at": "TEXT",
            "domain_age_days": "INTEGER",
            "tranco_rank": "INTEGER",
            "visual_similarity": "INTEGER DEFAULT 0",
        }.items():
            ensure_column(conn, "scan_results", column, definition)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS clients (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              domains TEXT NOT NULL,
              brands TEXT NOT NULL,
              keywords TEXT NOT NULL,
              official_emails TEXT NOT NULL,
              sectors TEXT NOT NULL,
              logos TEXT NOT NULL,
              sensitivity_level TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
            """
        )
        for column, definition in {
            "allowed_domains": "TEXT DEFAULT '[]'",
            "blocked_domains": "TEXT DEFAULT '[]'",
            "monitor_frequency": "TEXT DEFAULT 'daily'",
        }.items():
            ensure_column(conn, "clients", column, definition)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ct_hits (
              id TEXT PRIMARY KEY,
              client_id TEXT,
              keyword TEXT NOT NULL,
              domain TEXT NOT NULL,
              source TEXT NOT NULL,
              not_before TEXT,
              issuer TEXT,
              discovered_at TEXT NOT NULL,
              processed INTEGER DEFAULT 0
            )
            """
        )
        for column, definition in {
            "ips": "TEXT DEFAULT '[]'",
            "hosting": "TEXT DEFAULT '[]'",
            "asn": "TEXT DEFAULT '[]'",
            "risk_level": "TEXT DEFAULT 'Bajo'",
            "status": "TEXT DEFAULT 'Nueva'",
            "evidence": "TEXT DEFAULT '{}'",
        }.items():
            ensure_column(conn, "campaigns", column, definition)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
              id TEXT PRIMARY KEY,
              result_id TEXT,
              channel TEXT NOT NULL,
              destination TEXT,
              status TEXT NOT NULL,
              message TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS monitors (
              id TEXT PRIMARY KEY,
              client_id TEXT,
              legit_domain TEXT,
              keywords TEXT NOT NULL,
              interval_minutes INTEGER NOT NULL,
              limit_count INTEGER NOT NULL,
              take_screenshots INTEGER NOT NULL,
              status TEXT NOT NULL,
              last_run TEXT,
              created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS campaigns (
              id TEXT PRIMARY KEY,
              campaign_key TEXT NOT NULL UNIQUE,
              domains TEXT NOT NULL,
              size INTEGER NOT NULL,
              first_seen TEXT NOT NULL,
              last_seen TEXT NOT NULL,
              summary TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
              id TEXT PRIMARY KEY,
              scan_id TEXT NOT NULL,
              dominio_legitimo TEXT NOT NULL,
              dominio_sospechoso TEXT NOT NULL,
              tipo_similitud TEXT,
              ip TEXT,
              asn TEXT,
              hosting TEXT,
              whois_creation_date TEXT,
              tls_issuer TEXT,
              tls_not_before TEXT,
              tls_not_after TEXT,
              tls_recent INTEGER,
              http_status INTEGER,
              https INTEGER,
              titulo TEXT,
              formularios_detectados INTEGER,
              links_externos INTEGER,
              redirecciones TEXT,
              final_url TEXT,
              screenshot_path TEXT,
              html_path TEXT,
              html_hash TEXT,
              phishing_feed_match INTEGER,
              active INTEGER,
              urlscan_summary TEXT,
              risk_score INTEGER,
              risk_level TEXT,
              cti_report TEXT,
              fecha_analisis TEXT NOT NULL
            )
            """
        )


def db_rows(query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(query, params).fetchall()]


def insert_result(row: dict[str, Any]) -> None:
    keys = list(row.keys())
    placeholders = ", ".join("?" for _ in keys)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            f"INSERT INTO scan_results ({', '.join(keys)}) VALUES ({placeholders})",
            [row[key] for key in keys],
        )


def load_phishing_feed() -> set[str]:
    if not PHISHING_FEED_PATH.exists():
        return set()
    indicators = set()
    for line in PHISHING_FEED_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        domain = normalize_domain(line)
        if domain:
            indicators.add(domain)
    return indicators


def resolve_dns(domain: str) -> tuple[str | None, bool]:
    try:
        results = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        ip = results[0][4][0] if results else None
        return ip, bool(ip)
    except OSError:
        return None, False


def is_public_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        parsed = ipaddress.ip_address(ip)
        return not (
            parsed.is_private
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_reserved
            or parsed.is_unspecified
        )
    except ValueError:
        return False


def fetch_json(url: str, timeout: int = 6) -> dict[str, Any]:
    try:
        req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urlopen(req, timeout=timeout) as response:
            return json.loads(response.read(300_000).decode("utf-8", errors="ignore"))
    except Exception:
        return {}


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip() and not line.startswith("#")]


def json_loads(value: str | None, fallback: Any) -> Any:
    try:
        return json.loads(value or "")
    except Exception:
        return fallback


def domain_matches_suffix(domain: str, suffix: str) -> bool:
    clean_domain = normalize_domain(domain) or domain.lower().strip(".")
    clean_suffix = normalize_domain(suffix) or suffix.lower().strip(".")
    return clean_domain == clean_suffix or clean_domain.endswith(f".{clean_suffix}")


def load_trust_domains() -> set[str]:
    domains = set(TRUSTED_DOMAIN_SUFFIXES)
    domains.update(normalize_domain(line) or line for line in read_lines(TRUSTLIST_PATH))
    return {domain for domain in domains if domain}


def client_profile_for_domain(legit_domain: str) -> dict[str, Any]:
    rows = db_rows("SELECT * FROM clients ORDER BY created_at DESC")
    for row in rows:
        domains = json_loads(row.get("domains"), [])
        if any(domain_matches_suffix(legit_domain, domain) for domain in domains):
            return row
    return {}


def trust_signals_for(domain: str, hosting: str | None, legit_domain: str, client_id: str | None = None) -> dict[str, Any]:
    trusted = []
    risky = []
    trust_domains = load_trust_domains()
    for suffix in trust_domains:
        if domain_matches_suffix(domain, suffix):
            trusted.append(f"trusted_domain:{suffix}")
    if hosting and any(term in hosting.lower() for term in TRUSTED_HOSTING_TERMS):
        trusted.append(f"trusted_hosting:{hosting}")

    client = {}
    if client_id:
        rows = db_rows("SELECT * FROM clients WHERE id=?", (client_id,))
        client = rows[0] if rows else {}
    if not client:
        client = client_profile_for_domain(legit_domain)
    if client:
        official = json_loads(client.get("domains"), [])
        allowed = json_loads(client.get("allowed_domains"), [])
        blocked = json_loads(client.get("blocked_domains"), [])
        if any(domain_matches_suffix(domain, item) for item in official + allowed):
            trusted.append("client_allowed_domain")
        if any(domain_matches_suffix(domain, item) for item in blocked):
            risky.append("client_blocked_domain")
    return {"trusted": sorted(set(trusted)), "risky": sorted(set(risky)), "is_trusted": bool(trusted and not risky)}


def tranco_rank(domain: str) -> int | None:
    if not TRANCO_PATH.exists():
        return None
    target = normalize_domain(domain)
    try:
        with TRANCO_PATH.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                rank_text, _, listed_domain = line.strip().partition(",")
                if listed_domain and domain_matches_suffix(target, listed_domain):
                    return int(rank_text)
    except Exception:
        return None
    return None


def domain_age_days(creation_date: str | None) -> int | None:
    if not creation_date:
        return None
    try:
        created = datetime.fromisoformat(str(creation_date).replace("Z", "+00:00"))
        return max((datetime.now(timezone.utc) - created).days, 0)
    except ValueError:
        return None


def domain_reputation_profile(domain: str, creation_date: str | None, phishing_feed: set[str], sector_keywords: dict[str, list[str]], trust_signals: dict[str, Any]) -> dict[str, Any]:
    rank = tranco_rank(domain)
    age = domain_age_days(creation_date)
    newly_created = age is not None and age <= 30
    no_public_reputation = rank is None and not trust_signals.get("is_trusted")
    sensitive = bool(sector_keywords)
    return {
        "tranco_rank": rank,
        "domain_age_days": age,
        "newly_created": newly_created,
        "no_public_reputation": no_public_reputation,
        "blocklisted": domain in phishing_feed,
        "sensitive_keywords": sensitive,
        "trusted": bool(trust_signals.get("is_trusted")),
        "risk_hint": "raise" if newly_created and no_public_reputation and sensitive else "normal",
    }


def doh_query(domain: str, record_type: str) -> list[str]:
    clean = domain.strip(".")
    data = fetch_json(f"https://cloudflare-dns.com/dns-query?name={quote(clean)}&type={quote(record_type)}", timeout=6)
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    output = []
    for answer in answers:
        value = str(answer.get("data", "")).strip()
        if value:
            output.append(value.strip('"'))
    return sorted(set(output))


def email_security_analysis(domain: str, legit_domain: str = "") -> dict[str, Any]:
    mx = doh_query(domain, "MX")
    txt = doh_query(domain, "TXT")
    dmarc = doh_query(f"_dmarc.{domain}", "TXT")
    spf = [record for record in txt if "v=spf1" in record.lower()]
    mx_hosts = [record.split()[-1].strip(".").lower() for record in mx if record.split()]
    free_provider = any(any(provider in host for provider in FREE_EMAIL_PROVIDERS) for host in mx_hosts)
    spoof_distance = levenshtein(base_label(domain), base_label(legit_domain)) if legit_domain else None
    return {
        "mx_records": mx,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": {"status": "unknown", "note": "DKIM requiere selector; no se infiere de forma fiable sin datos del cliente."},
        "can_send_email": bool(mx),
        "free_provider": free_provider,
        "spoofing_similarity": spoof_distance is not None and spoof_distance <= 2,
        "status": "weak" if mx and (not spf or not dmarc) else "ok" if mx else "no_mx",
    }


def intel_owl_enrich_observable(observable: str, observable_type: str = "domain") -> dict[str, Any]:
    base_url = os.getenv("INTEL_OWL_URL", "").rstrip("/")
    token = os.getenv("INTEL_OWL_TOKEN", "")
    if not base_url or not token:
        return {"configured": False, "note": "Configura INTEL_OWL_URL e INTEL_OWL_TOKEN para enriquecimiento centralizado."}
    path = os.getenv("INTEL_OWL_ANALYZE_PATH", "/api/analyze_observable")
    headers = {"Authorization": f"Bearer {token}", "X-Api-Key": token}
    payload = {
        "observable_name": observable,
        "observable_classification": observable_type,
        "analyzers_requested": json_loads(os.getenv("INTEL_OWL_ANALYZERS", "[]"), []),
        "tags": ["dogui-awareness", "brand-protection"],
    }
    data = post_json(f"{base_url}{path}", payload, headers=headers, timeout=15)
    return {"configured": True, "observable": observable, "type": observable_type, "response": data}


def phishing_kit_analysis(html_text: str, final_url: str = "") -> dict[str, Any]:
    text = f"{html_text or ''}\n{final_url or ''}"
    matches: dict[str, list[str]] = {}
    for group, patterns in PHISHING_KIT_PATTERNS.items():
        found = []
        for pattern in patterns:
            if re.search(pattern, text, flags=re.I | re.S):
                found.append(pattern)
        if found:
            matches[group] = found
    yara_matches = []
    yara_dir = os.getenv("YARA_RULES_DIR", "")
    if yara_dir and Path(yara_dir).exists():
        try:
            import yara

            rule_files = {path.stem: str(path) for path in Path(yara_dir).glob("*.yar")}
            rule_files.update({path.stem: str(path) for path in Path(yara_dir).glob("*.yara")})
            if rule_files:
                rules = yara.compile(filepaths=rule_files)
                yara_matches = [str(match.rule) for match in rules.match(data=text.encode("utf-8", errors="ignore"))]
        except Exception:
            yara_matches = []
    score = min(sum(len(items) for items in matches.values()) * 15, 100)
    if yara_matches:
        score = min(score + 40, 100)
    return {
        "matched": bool(matches or yara_matches),
        "score": score,
        "matches": matches,
        "yara_matches": sorted(set(yara_matches)),
        "mode": "static_html_rules_plus_optional_yara",
        "note": "No ejecuta codigo; analiza HTML/rutas de forma estatica.",
    }


def image_hashes(path_value: str | None) -> dict[str, Any]:
    if not path_value:
        return {"available": False, "note": "screenshot no capturado"}
    path = ROOT_DIR / path_value
    if not path.exists():
        return {"available": False, "note": "archivo no existe"}
    try:
        from PIL import Image
    except Exception:
        return {"available": False, "note": "instala Pillow para aHash/dHash/pHash"}
    try:
        image = Image.open(path).convert("L")
        resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS")
        small = image.resize((8, 8), resample)
        pixels = list(small.getdata())
        avg = sum(pixels) / len(pixels)
        ahash = "".join("1" if pixel > avg else "0" for pixel in pixels)

        dhash_img = image.resize((9, 8), resample)
        dhash_pixels = list(dhash_img.getdata())
        dhash_bits = []
        for row in range(8):
            for col in range(8):
                dhash_bits.append("1" if dhash_pixels[row * 9 + col] > dhash_pixels[row * 9 + col + 1] else "0")

        phash_img = image.resize((16, 16), resample)
        phash_pixels = list(phash_img.getdata())
        phash_avg = sum(phash_pixels) / len(phash_pixels)
        phash = "".join("1" if pixel > phash_avg else "0" for pixel in phash_pixels[:64])
        return {
            "available": True,
            "ahash": f"{int(ahash, 2):016x}",
            "dhash": f"{int(''.join(dhash_bits), 2):016x}",
            "phash": f"{int(phash, 2):016x}",
            "algorithm": "Pillow grayscale average/difference/perceptual-lite",
        }
    except Exception as exc:
        return {"available": False, "note": str(exc)}


def visual_similarity_against_history(domain: str, visual_hash_json: dict[str, Any]) -> int:
    current = visual_hash_json.get("phash")
    if not current:
        return 0
    rows = db_rows("SELECT visual_hash_json FROM scan_results WHERE dominio_sospechoso != ? AND visual_hash_json IS NOT NULL ORDER BY fecha_analisis DESC LIMIT 200", (domain,))
    best = 0
    for row in rows:
        previous = json_loads(row.get("visual_hash_json"), {})
        other = previous.get("phash")
        if not other:
            continue
        try:
            distance = bin(int(current, 16) ^ int(other, 16)).count("1")
            similarity = max(0, 100 - int((distance / 64) * 100))
            best = max(best, similarity)
        except ValueError:
            continue
    return best


def lookup_asn(ip: str | None) -> tuple[str | None, str | None]:
    if not ip:
        return None, None
    data = fetch_json(f"https://ipwho.is/{ip}")
    asn = data.get("connection", {}).get("asn") if data.get("success") else None
    hosting = data.get("connection", {}).get("org") or data.get("isp")
    return str(asn) if asn else None, hosting


def collect_dns_records(domain: str) -> dict[str, Any]:
    records: dict[str, Any] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "resolved": False}
    try:
        for family, _type, _proto, _canon, sockaddr in socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP):
            if family == socket.AF_INET:
                records["A"].append(sockaddr[0])
            elif family == socket.AF_INET6:
                records["AAAA"].append(sockaddr[0])
        records["A"] = sorted(set(records["A"]))
        records["AAAA"] = sorted(set(records["AAAA"]))
        records["resolved"] = bool(records["A"] or records["AAAA"])
    except OSError as exc:
        records["error"] = str(exc)
    records["MX"] = doh_query(domain, "MX")
    records["NS"] = doh_query(domain, "NS")
    records["TXT"] = doh_query(domain, "TXT")[:20]
    return records


def lookup_domain_rdap(domain: str) -> tuple[str | None, str | None, dict[str, Any]]:
    data = fetch_json(f"https://rdap.org/domain/{domain}")
    events = data.get("events", []) if isinstance(data, dict) else []
    creation = None
    for event in events:
        if event.get("eventAction") in {"registration", "created"}:
            creation = event.get("eventDate")
            break
    registrar = None
    for entity in data.get("entities", []) if isinstance(data, dict) else []:
        roles = entity.get("roles", [])
        if "registrar" in roles:
            registrar = entity.get("handle")
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if len(item) >= 4 and item[0] in {"fn", "org"}:
                        registrar = item[3]
                        break
            break
    return creation, registrar, data if isinstance(data, dict) else {}


def inspect_tls(domain: str) -> dict[str, Any]:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        issuer_parts = cert.get("issuer", [])
        issuer = ", ".join("=".join(item) for part in issuer_parts for item in part)
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        tls_recent = 0
        if not_before:
            try:
                parsed = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                tls_recent = 1 if (datetime.now(timezone.utc) - parsed).days <= 45 else 0
            except ValueError:
                tls_recent = 0
        return {"issuer": issuer, "not_before": not_before, "not_after": not_after, "tls_recent": tls_recent}
    except Exception:
        return {"issuer": None, "not_before": None, "not_after": None, "tls_recent": 0}


def fetch_http(domain: str) -> dict[str, Any]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"})
            with urlopen(req, timeout=8) as response:
                body = response.read(600_000)
                final_url = response.geturl()
                headers = dict(response.headers.items())
                text = body.decode("utf-8", errors="ignore")
                title_match = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.I | re.S)
                title = html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip()) if title_match else ""
                forms = len(re.findall(r"<form[\s>]", text, flags=re.I))
                links = len(re.findall(r"<a\s+[^>]*href=[\"']?https?://", text, flags=re.I))
                html_hash = hashlib.sha256(body).hexdigest()
                redirects = json.dumps([url, final_url]) if final_url != url else "[]"
                return {
                    "status": getattr(response, "status", None) or response.getcode(),
                    "https": 1 if final_url.startswith("https://") else 0,
                    "title": title[:300],
                    "forms": forms,
                    "links": links,
                    "redirects": redirects,
                    "final_url": final_url,
                    "html": text,
                    "html_hash": html_hash,
                    "headers": headers,
                    "active": 1,
                }
        except (URLError, TimeoutError, http.client.HTTPException, ssl.SSLError, OSError):
            continue
    return {
        "status": None,
        "https": 0,
        "title": "",
        "forms": 0,
        "links": 0,
        "redirects": "[]",
        "final_url": "",
        "html": "",
        "html_hash": "",
        "headers": {},
        "active": 0,
    }


def save_html(result_id: str, html_text: str) -> str | None:
    if not html_text:
        return None
    path = EVIDENCE_DIR / f"{result_id}.html"
    path.write_text(html_text, encoding="utf-8", errors="ignore")
    return str(path.relative_to(ROOT_DIR))


def save_json_artifact(result_id: str, suffix: str, payload: Any) -> str:
    path = EVIDENCE_DIR / f"{result_id}-{suffix}.json"
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return str(path.relative_to(ROOT_DIR))


def sha256_file(path_value: str | None) -> str:
    if not path_value:
        return ""
    path = ROOT_DIR / path_value
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def murmurhash3_32(data: bytes, seed: int = 0) -> int:
    data = bytearray(data)
    length = len(data)
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h1 = seed
    rounded_end = length & 0xFFFFFFFC
    for i in range(0, rounded_end, 4):
        k1 = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = length & 0x03
    if tail == 3:
        k1 ^= data[rounded_end + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    if h1 & 0x80000000:
        h1 = -((~h1 + 1) & 0xFFFFFFFF)
    return h1


def fetch_bytes(url: str, timeout: int = 6, limit: int = 500_000) -> tuple[bytes, dict[str, str]]:
    try:
        req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        with urlopen(req, timeout=timeout) as response:
            return response.read(limit), dict(response.headers.items())
    except Exception:
        return b"", {}


def extract_favicon(domain: str, html_text: str, result_id: str) -> tuple[str | None, int | None]:
    candidates = []
    for match in re.finditer(r"<link[^>]+rel=[\"'][^\"']*icon[^\"']*[\"'][^>]*>", html_text or "", flags=re.I):
        href_match = re.search(r"href=[\"']([^\"']+)", match.group(0), flags=re.I)
        if href_match:
            href = href_match.group(1)
            if href.startswith("//"):
                href = "https:" + href
            elif href.startswith("/"):
                href = f"https://{domain}{href}"
            elif not href.startswith("http"):
                href = f"https://{domain}/{href.lstrip('./')}"
            candidates.append(href)
    candidates.append(f"https://{domain}/favicon.ico")
    for url in candidates[:4]:
        content, _headers = fetch_bytes(url)
        if content:
            path = EVIDENCE_DIR / f"{result_id}-favicon.ico"
            path.write_bytes(content)
            return str(path.relative_to(ROOT_DIR)), murmurhash3_32(content)
    return None, None


def detect_sensitive_fields(html_text: str) -> list[str]:
    text = (html_text or "").lower()
    detected = set()
    for match in re.finditer(r"<(?:input|textarea|select)[^>]*>", text, flags=re.I):
        field = match.group(0)
        for term in SENSITIVE_FIELDS:
            if term in field:
                detected.add(term)
    for term in SENSITIVE_FIELDS:
        if re.search(rf"\b{re.escape(term)}\b", text):
            detected.add(term)
    return sorted(detected)


def detect_sector_keywords(html_text: str, domain: str) -> dict[str, list[str]]:
    text = f"{html_text or ''} {domain}".lower()
    output: dict[str, list[str]] = {}
    for sector, keywords in SECTOR_KEYWORDS.items():
        found = sorted({keyword for keyword in keywords if keyword.lower() in text})
        if found:
            output[sector] = found
    return output


def extract_ga_ids(html_text: str) -> list[str]:
    return sorted(set(re.findall(r"\b(?:UA-\d{4,}-\d+|G-[A-Z0-9]{6,}|GT-[A-Z0-9]{6,})\b", html_text or "")))


def url_structure(final_url: str) -> str:
    parsed = urlparse(final_url or "")
    parts = [part for part in parsed.path.split("/") if part]
    return "/" + "/".join(parts[:3]) if parts else "/"


def capture_screenshot(domain: str, result_id: str) -> str | None:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None

    path = EVIDENCE_DIR / f"{result_id}.png"
    url = f"https://{domain}/"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1366, "height": 900}, user_agent=USER_AGENT)
            page.goto(url, wait_until="domcontentloaded", timeout=12_000)
            page.screenshot(path=str(path), full_page=True)
            browser.close()
        return str(path.relative_to(ROOT_DIR))
    except Exception:
        return None


def query_urlscan(domain: str) -> str:
    data = fetch_json(f"https://urlscan.io/api/v1/search/?q=domain:{domain}", timeout=7)
    total = data.get("total")
    if total is None:
        return ""
    return json.dumps({"total": total, "results": data.get("results", [])[:3]}, ensure_ascii=False)


def post_form(url: str, data: dict[str, str], headers: dict[str, str] | None = None, timeout: int = 8) -> dict[str, Any]:
    try:
        encoded = urlencode(data).encode("utf-8")
        req = Request(url, data=encoded, headers={"User-Agent": USER_AGENT, "Content-Type": "application/x-www-form-urlencoded", **(headers or {})})
        with urlopen(req, timeout=timeout) as response:
            return json.loads(response.read(300_000).decode("utf-8", errors="ignore"))
    except Exception:
        return {}


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: int = 8) -> dict[str, Any]:
    try:
        req = Request(url, data=json.dumps(payload).encode("utf-8"), headers={"User-Agent": USER_AGENT, "Content-Type": "application/json", **(headers or {})})
        with urlopen(req, timeout=timeout) as response:
            return json.loads(response.read(300_000).decode("utf-8", errors="ignore"))
    except Exception:
        return {}


def reputation_lookup(domain: str, ip: str | None, final_url: str, phishing_feed: set[str]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "phishing_database": {"listed": domain in phishing_feed},
        "urlhaus": {"listed": False},
        "phishtank": {"listed": False, "note": "configura PHISHTANK_API_KEY para consulta autenticada"},
        "google_safe_browsing": {"listed": False, "note": "configura GOOGLE_SAFE_BROWSING_KEY"},
        "urlscan": {},
        "virustotal": {"listed": False, "note": "configura VIRUSTOTAL_API_KEY"},
        "abuseipdb": {"listed": False, "note": "configura ABUSEIPDB_API_KEY"},
    }

    target_url = final_url or f"https://{domain}/"
    urlhaus = post_form("https://urlhaus-api.abuse.ch/v1/url/", {"url": target_url})
    if urlhaus:
        result["urlhaus"] = {
            "listed": urlhaus.get("query_status") == "ok",
            "status": urlhaus.get("url_status"),
            "threat": urlhaus.get("threat"),
        }

    urlscan_text = query_urlscan(domain)
    result["urlscan"] = json.loads(urlscan_text) if urlscan_text else {"total": 0}

    gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if gsb_key:
        payload = {
            "client": {"clientId": "dogui-awareness", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": target_url}],
            },
        }
        data = post_json(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={quote(gsb_key)}", payload)
        result["google_safe_browsing"] = {"listed": bool(data.get("matches")), "matches": data.get("matches", [])[:5]}

    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    if vt_key:
        try:
            req = Request(f"https://www.virustotal.com/api/v3/domains/{domain}", headers={"x-apikey": vt_key, "User-Agent": USER_AGENT})
            with urlopen(req, timeout=8) as response:
                data = json.loads(response.read(300_000).decode("utf-8", errors="ignore"))
        except Exception:
            data = {}
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        result["virustotal"] = {"listed": stats.get("malicious", 0) > 0, "stats": stats}

    abuse_key = os.getenv("ABUSEIPDB_API_KEY")
    if abuse_key and ip:
        try:
            req = Request(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(ip)}&maxAgeInDays=90",
                headers={"Key": abuse_key, "Accept": "application/json", "User-Agent": USER_AGENT},
            )
            with urlopen(req, timeout=8) as response:
                data = json.loads(response.read(300_000).decode("utf-8", errors="ignore"))
        except Exception:
            data = {}
        abuse = data.get("data", {})
        result["abuseipdb"] = {
            "listed": abuse.get("abuseConfidenceScore", 0) >= 25,
            "abuse_confidence": abuse.get("abuseConfidenceScore", 0),
            "total_reports": abuse.get("totalReports", 0),
        }

    return result


def calculate_risk(candidate: dict[str, Any], legit_domain: str, phishing_feed: set[str]) -> tuple[int, str]:
    score = 0
    suspicious = candidate["dominio_sospechoso"]
    if levenshtein(base_label(suspicious), base_label(legit_domain)) <= 2:
        score += 30
    if candidate.get("http_status") == 200:
        score += 20
    text = f"{candidate.get('titulo') or ''} {suspicious}".lower()
    if base_label(legit_domain) in text:
        score += 20
    if candidate.get("formularios_detectados", 0) > 0:
        score += 20
    if candidate.get("tls_recent"):
        score += 10
    if suspicious in phishing_feed:
        score += 30
    reputation = json.loads(candidate.get("reputation_json") or "{}") if candidate.get("reputation_json") else {}
    if any(source.get("listed") for source in reputation.values() if isinstance(source, dict)):
        score += 25
    if candidate.get("redirecciones") not in {"[]", "", None}:
        score += 10
    if not candidate.get("whois_creation_date"):
        score += 10
    if candidate.get("whois_creation_date"):
        try:
            created = datetime.fromisoformat(str(candidate["whois_creation_date"]).replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - created).days <= 30:
                score += 15
        except ValueError:
            pass
    hosting = (candidate.get("hosting") or "").lower()
    if any(term in hosting for term in ("bulletproof", "unknown", "offshore", "privacy")):
        score += 10
    if candidate.get("sensitive_fields") not in {"[]", "", None}:
        score += 25
    if candidate.get("sector_keywords") not in {"{}", "", None}:
        score += 10
    if candidate.get("favicon_hash_mmh3"):
        score += 5
    phishing_kit = json_loads(candidate.get("phishing_kit_json"), {})
    if phishing_kit.get("matched"):
        score += min(int(phishing_kit.get("score", 0) / 2), 35)
    domain_reputation = json_loads(candidate.get("domain_reputation_json"), {})
    if domain_reputation.get("risk_hint") == "raise":
        score += 20
    if domain_reputation.get("blocklisted"):
        score += 25
    if domain_reputation.get("trusted"):
        score -= 35
    trust_signals = json_loads(candidate.get("trust_signals"), {})
    if trust_signals.get("is_trusted"):
        score -= 25
    if trust_signals.get("risky"):
        score += 20
    email_security = json_loads(candidate.get("email_security_json"), {})
    if email_security.get("can_send_email") and email_security.get("spoofing_similarity"):
        score += 15
    if email_security.get("status") == "weak":
        score += 5
    if int(candidate.get("visual_similarity") or 0) >= 85:
        score += 20
    score = min(max(score, 0), 100)
    if score <= 30:
        level = "Bajo"
    elif score <= 60:
        level = "Medio"
    elif score <= 90:
        level = "Alto"
    else:
        level = "Critico"
    return score, level


def calculate_subscores(row: dict[str, Any]) -> tuple[int, int, int, int]:
    confidence = 20
    impact = 20
    exposure = 20
    urgency = 20
    if row.get("phishing_feed_match"):
        confidence += 35
        urgency += 25
    if row.get("sensitive_fields") not in {"[]", "", None}:
        confidence += 20
        impact += 30
        urgency += 20
    if row.get("active"):
        exposure += 25
        urgency += 15
    if row.get("http_status") == 200:
        exposure += 15
    if row.get("sector_keywords") not in {"{}", "", None}:
        confidence += 10
        impact += 15
    if row.get("redirecciones") not in {"[]", "", None}:
        confidence += 10
    if row.get("risk_score", 0) >= 70:
        urgency += 20
    if row.get("phishing_kit_json") not in {"{}", "", None}:
        kit = json_loads(row.get("phishing_kit_json"), {})
        if kit.get("matched"):
            confidence += 20
            urgency += 15
    if row.get("domain_reputation_json") not in {"{}", "", None}:
        reputation = json_loads(row.get("domain_reputation_json"), {})
        if reputation.get("trusted"):
            confidence -= 15
        if reputation.get("risk_hint") == "raise":
            confidence += 15
            urgency += 10
    if row.get("email_security_json") not in {"{}", "", None}:
        email_security = json_loads(row.get("email_security_json"), {})
        if email_security.get("can_send_email"):
            exposure += 10
        if email_security.get("spoofing_similarity"):
            impact += 10
    return tuple(min(max(value, 0), 100) for value in (confidence, impact, exposure, urgency))


def build_cti_report(row: dict[str, Any]) -> str:
    status = "se encuentra activo" if row.get("active") else "no resuelve o no respondio por HTTP"
    signals = []
    if row.get("formularios_detectados"):
        signals.append("formularios")
    if row.get("titulo"):
        signals.append("uso de titulo o marca visible")
    if row.get("tls_not_before"):
        signals.append("certificado TLS")
    if row.get("redirecciones") not in {"[]", "", None}:
        signals.append("redirecciones")
    if row.get("phishing_feed_match"):
        signals.append("coincidencia en feeds de phishing")
    kit = json_loads(row.get("phishing_kit_json"), {})
    if kit.get("matched"):
        signals.append("patrones de phishing kit")
    if int(row.get("visual_similarity") or 0) >= 85:
        signals.append("similitud visual alta con hallazgos previos")
    email_security = json_loads(row.get("email_security_json"), {})
    if email_security.get("can_send_email") and email_security.get("spoofing_similarity"):
        signals.append("dominio apto para correo con similitud al oficial")
    signal_text = ", ".join(signals) if signals else "senales tecnicas limitadas"
    return (
        f"Durante la revision del dominio {row['dominio_sospechoso']}, se identifico que el sitio {status} "
        f"y presenta caracteristicas asociadas a una posible suplantacion o sitio apocrifo. "
        f"El dominio mantiene similitud con {row['dominio_legitimo']} y se observaron elementos como {signal_text}. "
        f"Con base en los hallazgos, se considera un nivel de riesgo {row['risk_level']}. "
        "Se recomienda preservar evidencia, bloquear el dominio en DNS/proxy, monitorear infraestructura relacionada "
        "y reportar el abuso al proveedor correspondiente."
    )


def build_executive_report(row: dict[str, Any]) -> str:
    status = "activo" if row.get("active") else "inactivo o sin respuesta"
    return (
        f"Resumen ejecutivo: se detecto el dominio sospechoso {row['dominio_sospechoso']} relacionado con "
        f"{row['dominio_legitimo']}. El sitio esta {status} y presenta riesgo {row['risk_level']} "
        f"con score {row['risk_score']}. El impacto potencial incluye suplantacion de marca, captura de datos "
        "o distribucion de phishing. Se recomienda bloquear el indicador, preservar evidencia, reportar abuso "
        "al hosting/registrar y mantener monitoreo de dominios relacionados."
    )


def build_takedown_text(row: dict[str, Any]) -> str:
    return f"""Subject: Abuse report / phishing impersonation - {row['dominio_sospechoso']}

Hello Abuse Team,

We are reporting a suspected phishing or brand impersonation site.

Abuse summary:
- Suspicious domain: {row['dominio_sospechoso']}
- Legitimate domain/brand: {row['dominio_legitimo']}
- IP: {row.get('ip') or 'not resolved'}
- Hosting/ASN: {row.get('hosting') or 'unknown'} / {row.get('asn') or 'unknown'}
- Registrar: {row.get('registrar') or 'unknown'}
- Final URL: {row.get('final_url') or 'not available'}
- HTTP status: {row.get('http_status') or 'not available'}
- Risk level: {row.get('risk_level')} ({row.get('risk_score')})
- Evidence timestamp UTC: {row.get('fecha_analisis')}
- Screenshot: {row.get('screenshot_path') or 'not captured'}
- HTML evidence: {row.get('html_path') or 'not captured'}
- HTML SHA256: {row.get('html_hash') or 'not available'}
- Screenshot SHA256: {row.get('screenshot_hash') or 'not available'}
- Evidence JSON SHA256: {row.get('evidence_json_hash') or 'not available'}
- Scanner version: {row.get('scanner_version') or SCANNER_VERSION}
- Case ID: {row.get('case_id') or row.get('id')}

Reason for report:
The domain shows indicators consistent with phishing, brand impersonation, suspicious domain similarity,
credential/data collection, known phishing feed matches or related technical evidence.

Requested action:
Please review and suspend, block, or remove the malicious content according to your abuse policy.

Regards,
DOGUI Awareness CTI
"""


def analyze_candidate(legit_domain: str, candidate: dict[str, str], scan_id: str, phishing_feed: set[str], take_screenshot: bool, use_urlscan: bool) -> dict[str, Any]:
    suspicious = candidate["domain"]
    result_id = str(uuid.uuid4())
    dns_records = collect_dns_records(suspicious)
    ip, resolved = resolve_dns(suspicious)
    public_target = resolved and is_public_ip(ip)
    asn, hosting = lookup_asn(ip)
    tls = inspect_tls(suspicious) if public_target else {"issuer": None, "not_before": None, "not_after": None, "tls_recent": 0}
    http = fetch_http(suspicious) if public_target else {
        "status": None,
        "https": 0,
        "title": "",
        "forms": 0,
        "links": 0,
        "redirects": "[]",
        "final_url": "",
        "html": "",
        "html_hash": "",
        "headers": {},
        "active": 0,
    }
    whois_creation, registrar, whois_json = lookup_domain_rdap(suspicious)
    html_path = save_html(result_id, http.get("html", ""))
    screenshot_path = capture_screenshot(suspicious, result_id) if take_screenshot and http.get("active") else None
    screenshot_hash = sha256_file(screenshot_path)
    favicon_path, favicon_hash = extract_favicon(suspicious, http.get("html", ""), result_id) if http.get("active") else (None, None)
    favicon_sha256 = sha256_file(favicon_path)
    sensitive_fields = detect_sensitive_fields(http.get("html", ""))
    sector_keywords = detect_sector_keywords(http.get("html", ""), suspicious)
    ga_ids = extract_ga_ids(http.get("html", ""))
    reputation = reputation_lookup(suspicious, ip, http.get("final_url") or "", phishing_feed)
    trust_signals = trust_signals_for(suspicious, hosting, legit_domain)
    domain_reputation = domain_reputation_profile(suspicious, whois_creation, phishing_feed, sector_keywords, trust_signals)
    phishing_kit = phishing_kit_analysis(http.get("html", ""), http.get("final_url") or "")
    visual_hashes = image_hashes(screenshot_path)
    visual_similarity = visual_similarity_against_history(suspicious, visual_hashes) if visual_hashes.get("available") else 0
    email_security = email_security_analysis(suspicious, legit_domain)
    intel_owl = intel_owl_enrich_observable(suspicious, "domain") if os.getenv("INTEL_OWL_URL") else {"configured": False, "note": "Intel Owl no configurado."}
    headers_path = save_json_artifact(result_id, "headers", http.get("headers", {}))
    dns_path = save_json_artifact(result_id, "dns", dns_records)
    tls_path = save_json_artifact(result_id, "tls", tls)
    whois_path = save_json_artifact(result_id, "whois", whois_json)
    campaign_markers = []
    if favicon_hash:
        campaign_markers.append(f"fav:{favicon_hash}")
    if ip and http.get("title"):
        campaign_markers.append(f"ip-title:{ip}:{http.get('title')}")
    if tls.get("issuer") and http.get("title"):
        campaign_markers.append(f"tls-title:{tls.get('issuer')}:{http.get('title')}")
    if registrar and base_label(suspicious):
        campaign_markers.append(f"registrar-label:{registrar}:{base_label(suspicious)}")
    if http.get("html_hash"):
        campaign_markers.append(f"html:{http.get('html_hash')}")
    if not campaign_markers:
        campaign_markers.append("|".join([str(ip or ""), str(asn or ""), str(hosting or ""), str(http.get("title") or "")]))
    campaign_key = hashlib.sha256("|".join(campaign_markers[:4]).encode("utf-8")).hexdigest()[:16]
    row = {
        "id": result_id,
        "scan_id": scan_id,
        "dominio_legitimo": legit_domain,
        "dominio_sospechoso": suspicious,
        "tipo_similitud": candidate.get("similarity_type"),
        "ip": ip,
        "asn": asn,
        "hosting": hosting,
        "whois_creation_date": whois_creation,
        "registrar": registrar,
        "tls_issuer": tls.get("issuer"),
        "tls_not_before": tls.get("not_before"),
        "tls_not_after": tls.get("not_after"),
        "tls_recent": tls.get("tls_recent", 0),
        "http_status": http.get("status"),
        "https": http.get("https", 0),
        "titulo": http.get("title"),
        "formularios_detectados": http.get("forms", 0),
        "links_externos": http.get("links", 0),
        "redirecciones": http.get("redirects", "[]"),
        "final_url": http.get("final_url"),
        "screenshot_path": screenshot_path,
        "html_path": html_path,
        "html_hash": http.get("html_hash"),
        "screenshot_hash": screenshot_hash,
        "headers_json_path": headers_path,
        "dns_json_path": dns_path,
        "tls_json_path": tls_path,
        "whois_json_path": whois_path,
        "favicon_path": favicon_path,
        "favicon_hash_mmh3": favicon_hash,
        "favicon_sha256": favicon_sha256,
        "sensitive_fields": json.dumps(sensitive_fields, ensure_ascii=False),
        "sector_keywords": json.dumps(sector_keywords, ensure_ascii=False),
        "ga_ids": json.dumps(ga_ids, ensure_ascii=False),
        "url_structure": url_structure(http.get("final_url") or ""),
        "phishing_feed_match": 1 if suspicious in phishing_feed else 0,
        "active": http.get("active", 0),
        "urlscan_summary": json.dumps(reputation.get("urlscan", {}), ensure_ascii=False) if use_urlscan else "",
        "reputation_json": json.dumps(reputation, ensure_ascii=False),
        "risk_score": 0,
        "risk_level": "Bajo",
        "intel_owl_json": json.dumps(intel_owl, ensure_ascii=False),
        "trust_signals": json.dumps(trust_signals, ensure_ascii=False),
        "domain_reputation_json": json.dumps(domain_reputation, ensure_ascii=False),
        "phishing_kit_json": json.dumps(phishing_kit, ensure_ascii=False),
        "visual_hash_json": json.dumps(visual_hashes, ensure_ascii=False),
        "email_security_json": json.dumps(email_security, ensure_ascii=False),
        "visual_similarity": visual_similarity,
        "domain_age_days": domain_reputation.get("domain_age_days"),
        "tranco_rank": domain_reputation.get("tranco_rank"),
        "confidence_score": 0,
        "impact_score": 0,
        "exposure_score": 0,
        "urgency_score": 0,
        "scanner_version": SCANNER_VERSION,
        "case_id": f"DOGUI-{result_id[:8].upper()}",
        "custody_json_path": "",
        "evidence_json_hash": "",
        "analyst": "",
        "analyst_comments": "",
        "requires_takedown": 0,
        "client_notified": 0,
        "closed_at": "",
        "case_status": "Nuevo",
        "classification": "Pendiente",
        "campaign_key": campaign_key,
        "campaign_id": "",
        "nameservers": json.dumps(dns_records.get("NS", []), ensure_ascii=False),
        "cti_report": "",
        "executive_report": "",
        "takedown_text": "",
        "first_seen": now_iso(),
        "last_seen": now_iso(),
        "fecha_analisis": now_iso(),
    }
    row["risk_score"], row["risk_level"] = calculate_risk(row, legit_domain, phishing_feed)
    row["confidence_score"], row["impact_score"], row["exposure_score"], row["urgency_score"] = calculate_subscores(row)
    row["cti_report"] = build_cti_report(row)
    row["executive_report"] = build_executive_report(row)
    row["takedown_text"] = build_takedown_text(row)
    evidence_payload = {key: value for key, value in row.items() if key not in {"cti_report", "executive_report", "takedown_text"}}
    row["evidence_json_path"] = save_json_artifact(result_id, "evidence", evidence_payload)
    row["evidence_json_hash"] = sha256_file(row["evidence_json_path"])
    custody_payload = {
        "case_id": row["case_id"],
        "result_id": row["id"],
        "timestamp_utc": row["fecha_analisis"],
        "run_by": os.getenv("DOGUI_ANALYST", "system"),
        "scanner_version": SCANNER_VERSION,
        "html_sha256": row.get("html_hash") or "",
        "screenshot_sha256": row.get("screenshot_hash") or "",
        "evidence_json_sha256": row["evidence_json_hash"],
        "evidence_path": row["evidence_json_path"],
    }
    row["custody_json_path"] = save_json_artifact(result_id, "custody", custody_payload)
    insert_result(row)
    upsert_campaign(row)
    maybe_send_auto_alert(row)
    return row


def max_risk_level(values: list[str]) -> str:
    order = {"Bajo": 1, "Medio": 2, "Alto": 3, "Critico": 4}
    return max(values or ["Bajo"], key=lambda value: order.get(value, 0))


def upsert_campaign(row: dict[str, Any]) -> None:
    key = row.get("campaign_key")
    if not key:
        return
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        existing = conn.execute("SELECT * FROM campaigns WHERE campaign_key = ?", (key,)).fetchone()
        domain = row["dominio_sospechoso"]
        ip_values = [row.get("ip")] if row.get("ip") else []
        hosting_values = [row.get("hosting")] if row.get("hosting") else []
        asn_values = [row.get("asn")] if row.get("asn") else []
        evidence = {
            "favicon_hash_mmh3": row.get("favicon_hash_mmh3"),
            "favicon_sha256": row.get("favicon_sha256"),
            "html_hash": row.get("html_hash"),
            "screenshot_hash": row.get("screenshot_hash"),
            "visual_similarity": row.get("visual_similarity"),
            "campaign_key": row.get("campaign_key"),
        }
        if existing:
            domains = sorted(set(json.loads(existing["domains"]) + [domain]))
            ips = sorted(set(json_loads(existing["ips"], []) + ip_values))
            hosting = sorted(set(json_loads(existing["hosting"], []) + hosting_values))
            asn = sorted(set(json_loads(existing["asn"], []) + asn_values))
            risk_level = max_risk_level([existing["risk_level"], row.get("risk_level", "Bajo")])
            existing_evidence = json_loads(existing["evidence"], {})
            existing_evidence[domain] = evidence
            summary = f"Se identifico una posible campana coordinada con {len(domains)} dominios relacionados por infraestructura o contenido compartido."
            conn.execute(
                "UPDATE campaigns SET domains=?, size=?, last_seen=?, summary=?, ips=?, hosting=?, asn=?, risk_level=?, evidence=? WHERE campaign_key=?",
                (json.dumps(domains), len(domains), now_iso(), summary, json.dumps(ips), json.dumps(hosting), json.dumps(asn), risk_level, json.dumps(existing_evidence), key),
            )
            campaign_id = existing["id"]
        else:
            campaign_id = str(uuid.uuid4())
            summary = "Campana inicial con un dominio; se correlacionara al detectar infraestructura o contenido compartido."
            conn.execute(
                "INSERT INTO campaigns (id, campaign_key, domains, size, first_seen, last_seen, summary, ips, hosting, asn, risk_level, status, evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    campaign_id,
                    key,
                    json.dumps([domain]),
                    1,
                    now_iso(),
                    now_iso(),
                    summary,
                    json.dumps(ip_values),
                    json.dumps(hosting_values),
                    json.dumps(asn_values),
                    row.get("risk_level", "Bajo"),
                    "Nueva",
                    json.dumps({domain: evidence}),
                ),
            )
        conn.execute("UPDATE scan_results SET campaign_id=? WHERE id=?", (campaign_id, row["id"]))
        row["campaign_id"] = campaign_id


def should_alert(row: dict[str, Any]) -> bool:
    trust = json_loads(row.get("trust_signals"), {})
    if trust.get("is_trusted") and not trust.get("risky"):
        return False
    if row.get("risk_level") in {"Alto", "Critico"}:
        return True
    if row.get("active") and row.get("formularios_detectados"):
        return True
    if row.get("phishing_feed_match"):
        return True
    kit = json_loads(row.get("phishing_kit_json"), {})
    if kit.get("matched") and int(kit.get("score", 0)) >= 45:
        return True
    if int(row.get("visual_similarity") or 0) >= 85:
        return True
    if row.get("whois_creation_date"):
        try:
            created = datetime.fromisoformat(str(row["whois_creation_date"]).replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - created).days <= 30:
                return True
        except ValueError:
            pass
    if base_label(row.get("dominio_legitimo", "")) in f"{row.get('titulo') or ''} {row.get('dominio_sospechoso')}".lower():
        return True
    if row.get("campaign_id"):
        campaigns = db_rows("SELECT size, status FROM campaigns WHERE id=?", (row["campaign_id"],))
        if campaigns and campaigns[0].get("status") in {"Nueva", "En analisis", "Confirmada"} and int(campaigns[0].get("size") or 0) >= 2:
            return True
    return False


def record_alert(result_id: str, channel: str, destination: str, status: str, message: str) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO alerts (id, result_id, channel, destination, status, message, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), result_id, channel, destination, status, message[:4000], now_iso()),
        )


def send_webhook(url: str, payload: dict[str, Any]) -> bool:
    if not url:
        return False
    try:
        req = Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        with urlopen(req, timeout=8) as response:
            return 200 <= response.getcode() < 300
    except Exception:
        return False


def send_email_alert(subject: str, body: str) -> bool:
    host = os.getenv("SMTP_HOST")
    to_addr = os.getenv("ALERT_EMAIL_TO")
    from_addr = os.getenv("ALERT_EMAIL_FROM", to_addr or "dogui-alerts@example.local")
    if not host or not to_addr:
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            if os.getenv("SMTP_TLS", "true").lower() == "true":
                smtp.starttls()
            if os.getenv("SMTP_USER"):
                smtp.login(os.getenv("SMTP_USER", ""), os.getenv("SMTP_PASSWORD", ""))
            smtp.send_message(msg)
        return True
    except Exception:
        return False


def send_alerts_for_row(row: dict[str, Any], channels: list[str] | None = None) -> list[dict[str, Any]]:
    channels = channels or ["telegram", "email", "slack", "teams", "whatsapp"]
    message = f"DOGUI CTI alerta: {row['dominio_sospechoso']} riesgo {row['risk_level']} ({row['risk_score']}). {row.get('final_url') or ''}"
    output = []
    for channel in channels:
        channel = channel.lower()
        ok = False
        destination = ""
        if channel == "telegram":
            token = os.getenv("TELEGRAM_BOT_TOKEN")
            chat = os.getenv("TELEGRAM_CHAT_ID")
            destination = chat or ""
            ok = send_webhook(f"https://api.telegram.org/bot{token}/sendMessage" if token and chat else "", {"chat_id": chat, "text": message})
        elif channel in {"slack", "teams", "whatsapp"}:
            env_name = {"slack": "SLACK_WEBHOOK_URL", "teams": "TEAMS_WEBHOOK_URL", "whatsapp": "WHATSAPP_WEBHOOK_URL"}[channel]
            destination = os.getenv(env_name, "")
            ok = send_webhook(destination, {"text": message, "message": message})
        elif channel == "email":
            destination = os.getenv("ALERT_EMAIL_TO", "")
            ok = send_email_alert("DOGUI CTI alerta de phishing", message)
        status = "sent" if ok else "skipped"
        record_alert(row["id"], channel, destination, status, message)
        output.append({"channel": channel, "status": status})
    return output


def maybe_send_auto_alert(row: dict[str, Any]) -> None:
    if os.getenv("DOGUI_AUTO_ALERTS", "false").lower() == "true" and should_alert(row):
        send_alerts_for_row(row)


def query_certificate_transparency(keywords: list[str], limit: int) -> list[dict[str, Any]]:
    hits: dict[str, dict[str, Any]] = {}
    for keyword in keywords[:20]:
        clean = keyword.strip().lower()
        if not clean:
            continue
        url = f"https://crt.sh/?q=%25{quote(clean)}%25&output=json"
        data = fetch_json(url, timeout=12)
        rows = data if isinstance(data, list) else []
        for item in rows[:limit]:
            names = str(item.get("name_value", "")).splitlines()
            for name in names:
                domain = normalize_domain(name.replace("*.", ""))
                if domain and clean.replace(" ", "") in domain.replace("-", ""):
                    hits[domain] = {
                        "keyword": clean,
                        "domain": domain,
                        "source": "crt.sh",
                        "not_before": item.get("not_before"),
                        "issuer": item.get("issuer_name"),
                        "discovered_at": now_iso(),
                    }
            if len(hits) >= limit:
                break
    return list(hits.values())[:limit]


def store_ct_hits(hits: list[dict[str, Any]], client_id: str | None = None) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        for hit in hits:
            conn.execute(
                "INSERT OR IGNORE INTO ct_hits (id, client_id, keyword, domain, source, not_before, issuer, discovered_at, processed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), client_id, hit["keyword"], hit["domain"], hit["source"], hit.get("not_before"), hit.get("issuer"), hit["discovered_at"], 0),
            )


def rows_for_export(result_ids: list[str], confirmed_only: bool) -> list[dict[str, Any]]:
    where = []
    params: list[Any] = []
    if result_ids:
        placeholders = ",".join("?" for _ in result_ids)
        where.append(f"id IN ({placeholders})")
        params.extend(result_ids)
    if confirmed_only:
        where.append("(classification='Confirmado phishing' OR phishing_feed_match=1 OR risk_level IN ('Alto','Critico'))")
    query = "SELECT * FROM scan_results"
    if where:
        query += " WHERE " + " AND ".join(where)
    query += " ORDER BY fecha_analisis DESC LIMIT 1000"
    return db_rows(query, tuple(params))


def export_stix(rows: list[dict[str, Any]]) -> dict[str, Any]:
    objects = []
    for row in rows:
        domain_id = f"domain-name--{uuid.uuid5(uuid.NAMESPACE_DNS, row['dominio_sospechoso'])}"
        objects.append({"type": "domain-name", "spec_version": "2.1", "id": domain_id, "value": row["dominio_sospechoso"]})
        if row.get("ip"):
            objects.append({"type": "ipv4-addr", "spec_version": "2.1", "id": f"ipv4-addr--{uuid.uuid5(uuid.NAMESPACE_DNS, row['ip'])}", "value": row["ip"]})
        if row.get("html_hash"):
            objects.append({"type": "file", "spec_version": "2.1", "id": f"file--{uuid.uuid5(uuid.NAMESPACE_DNS, row['html_hash'])}", "hashes": {"SHA-256": row["html_hash"]}})
        objects.append({
            "type": "report",
            "spec_version": "2.1",
            "id": f"report--{uuid.uuid5(uuid.NAMESPACE_DNS, row['id'])}",
            "name": f"DOGUI CTI {row['dominio_sospechoso']}",
            "published": row["fecha_analisis"],
            "object_refs": [domain_id],
            "labels": ["phishing", row.get("risk_level", "unknown").lower()],
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def export_misp(rows: list[dict[str, Any]]) -> dict[str, Any]:
    attributes = []
    for row in rows:
        attributes.append({"type": "domain", "category": "Network activity", "value": row["dominio_sospechoso"], "comment": row.get("cti_report", "")[:500]})
        if row.get("final_url"):
            attributes.append({"type": "url", "category": "Network activity", "value": row["final_url"]})
        if row.get("ip"):
            attributes.append({"type": "ip-dst", "category": "Network activity", "value": row["ip"]})
        if row.get("html_hash"):
            attributes.append({"type": "sha256", "category": "Payload delivery", "value": row["html_hash"]})
    return {"Event": {"info": "DOGUI Awareness phishing/apocrifo indicators", "threat_level_id": "2", "analysis": "1", "Attribute": attributes}}


def export_opencti(rows: list[dict[str, Any]]) -> dict[str, Any]:
    observables = []
    for row in rows:
        observables.append({"type": "domain-name", "value": row["dominio_sospechoso"], "x_opencti_score": row.get("risk_score", 0)})
        if row.get("ip"):
            observables.append({"type": "ipv4-addr", "value": row["ip"], "x_opencti_score": row.get("risk_score", 0)})
        if row.get("final_url"):
            observables.append({"type": "url", "value": row["final_url"], "x_opencti_score": row.get("risk_score", 0)})
    return {"source": "DOGUI Awareness CTI", "observables": observables}


def export_flat(rows: list[dict[str, Any]], flavor: str) -> list[dict[str, Any]]:
    return [
        {
            "TimeGenerated": row.get("fecha_analisis"),
            "IndicatorType": "domain-name",
            "IndicatorValue": row.get("dominio_sospechoso"),
            "IPAddress": row.get("ip"),
            "RiskScore": row.get("risk_score"),
            "RiskLevel": row.get("risk_level"),
            "ConfidenceScore": row.get("confidence_score"),
            "Source": "DOGUI Awareness CTI",
            "Platform": flavor,
        }
        for row in rows
    ]


def push_to_misp(payload: dict[str, Any]) -> bool:
    url = os.getenv("MISP_URL", "").rstrip("/")
    key = os.getenv("MISP_API_KEY", "")
    if not url or not key:
        return False
    try:
        req = Request(
            f"{url}/events/add",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": key, "Accept": "application/json", "Content-Type": "application/json", "User-Agent": USER_AGENT},
        )
        with urlopen(req, timeout=12) as response:
            return 200 <= response.getcode() < 300
    except Exception:
        return False


def push_to_opencti(payload: dict[str, Any]) -> bool:
    url = os.getenv("OPENCTI_URL", "").rstrip("/")
    token = os.getenv("OPENCTI_TOKEN", "")
    if not url or not token:
        return False
    try:
        req = Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": USER_AGENT},
        )
        with urlopen(req, timeout=12) as response:
            return 200 <= response.getcode() < 300
    except Exception:
        return False


@app.on_event("startup")
def startup() -> None:
    init_db()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "dogui-awareness-cti", "version": SCANNER_VERSION}


@app.post("/feeds/phishing")
def import_phishing_feed(payload: ImportFeedRequest) -> dict[str, int]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PHISHING_FEED_PATH.write_text(payload.indicators, encoding="utf-8")
    return {"loaded": len(load_phishing_feed())}


@app.post("/scan/domain")
def scan_domain(payload: DomainScanRequest) -> dict[str, Any]:
    init_db()
    legit_domain = normalize_domain(payload.legit_domain)
    if not legit_domain:
        raise HTTPException(status_code=400, detail="Dominio legitimo invalido.")
    scan_id = str(uuid.uuid4())
    variants = generate_variants(legit_domain, payload.keywords, payload.tlds, payload.limit)
    phishing_feed = load_phishing_feed()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO scans (id, legit_domain, created_at, total) VALUES (?, ?, ?, ?)",
            (scan_id, legit_domain, now_iso(), len(variants)),
        )
    results = [
        analyze_candidate(legit_domain, candidate, scan_id, phishing_feed, payload.take_screenshots, payload.use_urlscan)
        for candidate in variants
    ]
    return {"scan_id": scan_id, "legit_domain": legit_domain, "total": len(results), "results": results}


@app.get("/scan/results")
def scan_results(limit: int = 100) -> dict[str, Any]:
    init_db()
    rows = db_rows(
        """
        SELECT id, scan_id, dominio_legitimo, dominio_sospechoso, ip, http_status, https,
               phishing_feed_match, risk_score, risk_level, fecha_analisis
        FROM scan_results
        ORDER BY fecha_analisis DESC
        LIMIT ?
        """,
        (min(max(limit, 1), 500),),
    )
    summary = db_rows(
        """
        SELECT
          COUNT(*) AS total,
          SUM(active) AS active,
          SUM(phishing_feed_match) AS phishing,
          SUM(CASE WHEN risk_level='Bajo' THEN 1 ELSE 0 END) AS bajo,
          SUM(CASE WHEN risk_level='Medio' THEN 1 ELSE 0 END) AS medio,
          SUM(CASE WHEN risk_level='Alto' THEN 1 ELSE 0 END) AS alto,
          SUM(CASE WHEN risk_level='Critico' THEN 1 ELSE 0 END) AS critico
        FROM scan_results
        """
    )[0]
    return {"summary": summary, "results": rows}


@app.get("/scan/result/{result_id}")
def scan_result(result_id: str) -> dict[str, Any]:
    init_db()
    rows = db_rows("SELECT * FROM scan_results WHERE id = ?", (result_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Resultado no encontrado.")
    return rows[0]


@app.get("/report/{result_id}")
def report(result_id: str) -> PlainTextResponse:
    result = scan_result(result_id)
    return PlainTextResponse(result["cti_report"])


@app.get("/evidence/{filename}")
def evidence(filename: str) -> FileResponse:
    safe_name = Path(filename).name
    path = EVIDENCE_DIR / safe_name
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidencia no encontrada.")
    return FileResponse(path)


@app.post("/clients")
def create_client(payload: ClientRequest) -> dict[str, Any]:
    init_db()
    client_id = str(uuid.uuid4())
    domains = [normalize_domain(domain) for domain in payload.domains]
    domains = [domain for domain in domains if domain]
    allowed_domains = [normalize_domain(domain) for domain in payload.allowed_domains]
    allowed_domains = [domain for domain in allowed_domains if domain]
    blocked_domains = [normalize_domain(domain) for domain in payload.blocked_domains]
    blocked_domains = [domain for domain in blocked_domains if domain]
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO clients (id, name, domains, brands, keywords, official_emails, sectors, logos, sensitivity_level, created_at, allowed_domains, blocked_domains, monitor_frequency) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                client_id,
                payload.name,
                json.dumps(domains),
                json.dumps(payload.brands),
                json.dumps(payload.keywords),
                json.dumps(payload.official_emails),
                json.dumps(payload.sectors),
                json.dumps(payload.logos),
                payload.sensitivity_level,
                now_iso(),
                json.dumps(allowed_domains),
                json.dumps(blocked_domains),
                payload.monitor_frequency,
            ),
        )
    return {"id": client_id, "name": payload.name, "domains": domains, "allowed_domains": allowed_domains, "blocked_domains": blocked_domains}


@app.post("/clients/{client_id}/keywords")
def add_client_keywords(client_id: str, payload: ClientKeywordsRequest) -> dict[str, Any]:
    rows = db_rows("SELECT * FROM clients WHERE id=?", (client_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Cliente no encontrado.")
    current = json.loads(rows[0]["keywords"])
    merged = sorted(set(current + payload.keywords))
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE clients SET keywords=? WHERE id=?", (json.dumps(merged), client_id))
    return {"client_id": client_id, "keywords": merged}


@app.get("/clients")
def list_clients() -> dict[str, Any]:
    rows = db_rows("SELECT * FROM clients ORDER BY created_at DESC")
    for row in rows:
        for field in ("domains", "brands", "keywords", "official_emails", "sectors", "logos", "allowed_domains", "blocked_domains"):
            row[field] = json_loads(row.get(field), [])
    return {"clients": rows}


@app.post("/trustlists")
def update_trustlists(payload: TrustListRequest) -> dict[str, Any]:
    init_db()
    current = [] if payload.replace else read_lines(TRUSTLIST_PATH)
    incoming = [normalize_domain(domain) or domain.strip().lower() for domain in payload.domains]
    domains = sorted({domain for domain in current + incoming if domain})
    TRUSTLIST_PATH.write_text("\n".join(domains) + ("\n" if domains else ""), encoding="utf-8")
    return {"total": len(domains), "path": str(TRUSTLIST_PATH.relative_to(ROOT_DIR))}


@app.get("/email-security")
def email_security(domain: str, legit_domain: str = "") -> dict[str, Any]:
    normalized = normalize_domain(domain)
    if not normalized:
        raise HTTPException(status_code=400, detail="Dominio invalido.")
    return email_security_analysis(normalized, normalize_domain(legit_domain or ""))


@app.post("/intel-owl/enrich")
def intel_owl_enrich(payload: IntelOwlEnrichRequest) -> dict[str, Any]:
    init_db()
    observable = payload.observable or ""
    observable_type = payload.observable_type
    result_id = payload.result_id
    if result_id:
        rows = db_rows("SELECT * FROM scan_results WHERE id=?", (result_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Resultado no encontrado.")
        row = rows[0]
        observable = observable or row.get("dominio_sospechoso") or row.get("ip") or row.get("final_url") or ""
        observable_type = "domain" if observable == row.get("dominio_sospechoso") else "ip" if observable == row.get("ip") else "url"
    if not observable:
        raise HTTPException(status_code=400, detail="Observable requerido.")
    data = intel_owl_enrich_observable(observable, observable_type)
    if result_id:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE scan_results SET intel_owl_json=? WHERE id=?", (json.dumps(data, ensure_ascii=False), result_id))
    return data


def classifier_assist(row: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "domain": row.get("dominio_sospechoso"),
        "risk_score": row.get("risk_score"),
        "risk_level": row.get("risk_level"),
        "technical": {
            "active": row.get("active"),
            "forms": row.get("formularios_detectados"),
            "phishing_feed_match": row.get("phishing_feed_match"),
            "sensitive_fields": json_loads(row.get("sensitive_fields"), []),
            "domain_reputation": json_loads(row.get("domain_reputation_json"), {}),
            "phishing_kit": json_loads(row.get("phishing_kit_json"), {}),
            "email_security": json_loads(row.get("email_security_json"), {}),
            "trust_signals": json_loads(row.get("trust_signals"), {}),
        },
    }
    webhook = os.getenv("DOGUI_AI_CLASSIFIER_URL", "")
    if webhook:
        data = post_json(webhook, payload, timeout=20)
        if data:
            data["mode"] = "external_ai_classifier"
            return data
    classification = "legitimo"
    explanation = "El hallazgo tiene senales tecnicas limitadas."
    if payload["technical"]["trust_signals"].get("is_trusted"):
        classification = "falso positivo"
        explanation = "Coincide con dominios/proveedores confiables o permitidos."
    elif row.get("risk_level") in {"Alto", "Critico"} or payload["technical"]["phishing_kit"].get("matched"):
        classification = "phishing"
        explanation = "Presenta riesgo alto, formularios, reputacion negativa o patrones de kit de phishing."
    elif int(row.get("risk_score") or 0) >= 40:
        classification = "sospechoso"
        explanation = "Presenta similitud, infraestructura o contenido que requiere revision manual."
    return {
        "mode": "local_ai_assist_rules",
        "classification": classification,
        "explanation": explanation,
        "executive_summary": build_executive_report(row),
        "recommendation": "Validar evidencia, confirmar con el cliente y ejecutar takedown si el analista lo aprueba.",
        "analyst_required": True,
    }


@app.get("/classifier/{result_id}")
def classifier(result_id: str) -> dict[str, Any]:
    return classifier_assist(scan_result(result_id))


@app.post("/review/{result_id}")
def review_result(result_id: str, payload: ReviewRequest) -> dict[str, Any]:
    status = payload.status if payload.status in CASE_STATUSES else "Sospechoso"
    classification = status
    with sqlite3.connect(DB_PATH) as conn:
        updated = conn.execute(
            """
            UPDATE scan_results
            SET analyst=?, analyst_comments=?, case_status=?, classification=?,
                requires_takedown=?, client_notified=?, closed_at=?
            WHERE id=?
            """,
            (
                payload.analyst,
                payload.comments,
                status,
                classification,
                1 if payload.requires_takedown else 0,
                1 if payload.client_notified else 0,
                payload.closed_at or "",
                result_id,
            ),
        ).rowcount
    if not updated:
        raise HTTPException(status_code=404, detail="Resultado no encontrado.")
    return {"id": result_id, "status": status, "analyst": payload.analyst}


@app.post("/ct/monitor")
def ct_monitor(payload: CTMonitorRequest) -> dict[str, Any]:
    init_db()
    hits = query_certificate_transparency(payload.keywords, payload.limit)
    store_ct_hits(hits)
    return {"total": len(hits), "hits": hits}


@app.get("/reputation")
def reputation(domain: str, url: str = "", ip: str = "") -> dict[str, Any]:
    normalized = normalize_domain(domain or url)
    if not normalized:
        raise HTTPException(status_code=400, detail="Dominio o URL invalida.")
    return reputation_lookup(normalized, ip or None, url, load_phishing_feed())


def monitor_context(client_id: str | None) -> tuple[list[str], list[str], list[str]]:
    if not client_id:
        return [], [], []
    rows = db_rows("SELECT domains, brands, keywords FROM clients WHERE id=?", (client_id,))
    if not rows:
        return [], [], []
    row = rows[0]
    domains = json.loads(row["domains"] or "[]")
    brands = json.loads(row["brands"] or "[]")
    keywords = json.loads(row["keywords"] or "[]")
    return domains, brands, keywords


def execute_monitor_cycle(monitor_id: str, payload: MonitorStartRequest) -> dict[str, Any]:
    client_domains, client_brands, client_keywords = monitor_context(payload.client_id)
    keywords = sorted(set([item.strip() for item in payload.keywords + client_brands + client_keywords if item.strip()]))
    domains = sorted(set([domain for domain in client_domains + [normalize_domain(payload.legit_domain or "")] if domain]))

    ct_hits: list[dict[str, Any]] = []
    if keywords:
        ct_hits = query_certificate_transparency(keywords, payload.limit)
        store_ct_hits(ct_hits, payload.client_id)

    scans: list[dict[str, Any]] = []
    for domain in domains[:10]:
        scan_payload = DomainScanRequest(
            legit_domain=domain,
            keywords=keywords[:40],
            limit=payload.limit,
            take_screenshots=payload.take_screenshots,
            use_urlscan=True,
        )
        scans.append(scan_domain(scan_payload))

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE monitors SET last_run=?, status='running' WHERE id=?", (now_iso(), monitor_id))
    return {"ct_hits": len(ct_hits), "scans": len(scans)}


def monitor_worker(monitor_id: str, payload: MonitorStartRequest) -> None:
    stop_event = MONITOR_STOP_FLAGS[monitor_id]
    while not stop_event.is_set():
        try:
            execute_monitor_cycle(monitor_id, payload)
        except Exception as exc:
            record_alert(monitor_id, "monitor", "scheduler", "error", f"Monitor {monitor_id} fallo: {exc}")
        if stop_event.wait(max(payload.interval_minutes, 15) * 60):
            break
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE monitors SET status=? WHERE id=?", ("stopped", monitor_id))


@app.post("/monitor/start")
def monitor_start(payload: MonitorStartRequest) -> dict[str, Any]:
    init_db()
    if not payload.client_id and not payload.legit_domain and not payload.keywords:
        raise HTTPException(status_code=400, detail="Agrega client_id, legit_domain o keywords para monitorear.")
    monitor_id = str(uuid.uuid4())
    normalized_domain = normalize_domain(payload.legit_domain or "")
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO monitors (id, client_id, legit_domain, keywords, interval_minutes, limit_count, take_screenshots, status, last_run, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                monitor_id,
                payload.client_id,
                normalized_domain,
                json.dumps(payload.keywords),
                payload.interval_minutes,
                payload.limit,
                1 if payload.take_screenshots else 0,
                "running",
                None,
                now_iso(),
            ),
        )
    MONITOR_STOP_FLAGS[monitor_id] = threading.Event()
    thread = threading.Thread(target=monitor_worker, args=(monitor_id, payload), daemon=True)
    MONITOR_THREADS[monitor_id] = thread
    thread.start()
    return {
        "monitor_id": monitor_id,
        "status": "running",
        "note": "Scheduler iniciado en segundo plano. En produccion usa un worker persistente o cron externo si tu hosting reinicia procesos.",
    }


@app.get("/monitor/status")
def monitor_status() -> dict[str, Any]:
    init_db()
    rows = db_rows("SELECT * FROM monitors ORDER BY created_at DESC")
    for row in rows:
        row["keywords"] = json.loads(row["keywords"] or "[]")
        row["thread_alive"] = bool(MONITOR_THREADS.get(row["id"]) and MONITOR_THREADS[row["id"]].is_alive())
    return {"monitors": rows}


@app.post("/monitor/stop/{monitor_id}")
def monitor_stop(monitor_id: str) -> dict[str, Any]:
    stop_event = MONITOR_STOP_FLAGS.get(monitor_id)
    if stop_event:
        stop_event.set()
    with sqlite3.connect(DB_PATH) as conn:
        updated = conn.execute("UPDATE monitors SET status=? WHERE id=?", ("stopping", monitor_id)).rowcount
    if not updated:
        raise HTTPException(status_code=404, detail="Monitor no encontrado.")
    return {"monitor_id": monitor_id, "status": "stopping"}


@app.get("/alerts")
def get_alerts(limit: int = 100) -> dict[str, Any]:
    rows = db_rows("SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (min(max(limit, 1), 500),))
    return {"alerts": rows}


@app.post("/alerts/send")
def send_alert(payload: AlertRequest) -> dict[str, Any]:
    rows = db_rows("SELECT * FROM scan_results WHERE id=?", (payload.result_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Resultado no encontrado.")
    return {"sent": send_alerts_for_row(rows[0], payload.channels)}


@app.get("/campaigns")
def campaigns_endpoint() -> dict[str, Any]:
    rows = db_rows("SELECT * FROM campaigns ORDER BY size DESC, last_seen DESC")
    for row in rows:
        row["domains"] = json.loads(row["domains"])
        row["ips"] = json_loads(row.get("ips"), [])
        row["hosting"] = json_loads(row.get("hosting"), [])
        row["asn"] = json_loads(row.get("asn"), [])
        row["evidence"] = json_loads(row.get("evidence"), {})
    return {"campaigns": rows}


@app.get("/campaigns/{campaign_id}")
def campaign_detail(campaign_id: str) -> dict[str, Any]:
    rows = db_rows("SELECT * FROM campaigns WHERE id=?", (campaign_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Campana no encontrada.")
    campaign = rows[0]
    campaign["domains"] = json_loads(campaign.get("domains"), [])
    campaign["ips"] = json_loads(campaign.get("ips"), [])
    campaign["hosting"] = json_loads(campaign.get("hosting"), [])
    campaign["asn"] = json_loads(campaign.get("asn"), [])
    campaign["evidence"] = json_loads(campaign.get("evidence"), {})
    results = db_rows("SELECT * FROM scan_results WHERE campaign_id=? ORDER BY fecha_analisis DESC", (campaign_id,))
    return {"campaign": campaign, "results": results}


@app.get("/takedown/{result_id}")
def takedown(result_id: str) -> PlainTextResponse:
    result = scan_result(result_id)
    return PlainTextResponse(result.get("takedown_text") or build_takedown_text(result))


@app.get("/report/{result_id}/executive")
def executive_report(result_id: str) -> PlainTextResponse:
    result = scan_result(result_id)
    return PlainTextResponse(result.get("executive_report") or build_executive_report(result))


@app.post("/ioc/export")
def ioc_export(payload: IOCExportRequest) -> Any:
    rows = rows_for_export(payload.result_ids, payload.confirmed_only)
    fmt = payload.format.lower()
    if fmt == "stix":
        data = export_stix(rows)
    elif fmt == "misp":
        data = export_misp(rows)
        if payload.push:
            data["pushed"] = push_to_misp(data)
    elif fmt == "opencti":
        data = export_opencti(rows)
        if payload.push:
            data["pushed"] = push_to_opencti(data)
    elif fmt in {"elastic", "sentinel", "wazuh"}:
        data = export_flat(rows, fmt)
    elif fmt == "csv":
        header = ["domain", "url", "ip", "asn", "risk_score", "risk_level", "confidence", "html_hash", "screenshot_hash"]
        lines = [",".join(header)]
        for row in rows:
            lines.append(",".join(json.dumps(str(row.get(key, ""))) for key in ["dominio_sospechoso", "final_url", "ip", "asn", "risk_score", "risk_level", "confidence_score", "html_hash", "screenshot_hash"]))
        return PlainTextResponse("\n".join(lines), media_type="text/csv")
    else:
        data = rows
    return JSONResponse(data)


@app.post("/false-positive/{result_id}")
def mark_false_positive(result_id: str, payload: FalsePositiveRequest) -> dict[str, Any]:
    status = payload.status if payload.status in CASE_STATUSES else "Falso positivo"
    classification = "Falso positivo" if status == "Falso positivo" else status
    with sqlite3.connect(DB_PATH) as conn:
        updated = conn.execute(
            "UPDATE scan_results SET case_status=?, classification=?, risk_score=CASE WHEN ?='Falso positivo' THEN 0 ELSE risk_score END, risk_level=CASE WHEN ?='Falso positivo' THEN 'Bajo' ELSE risk_level END WHERE id=?",
            (status, classification, status, status, result_id),
        ).rowcount
    if not updated:
        raise HTTPException(status_code=404, detail="Resultado no encontrado.")
    return {"id": result_id, "status": status, "note": payload.note}


@app.get("/dashboard/summary")
def dashboard_summary() -> dict[str, Any]:
    summary = scan_results(limit=1)["summary"]
    by_day = db_rows("SELECT substr(fecha_analisis,1,10) AS day, COUNT(*) AS total FROM scan_results GROUP BY day ORDER BY day DESC LIMIT 30")
    top_hosting = db_rows("SELECT COALESCE(hosting,'unknown') AS hosting, COUNT(*) AS total FROM scan_results GROUP BY hosting ORDER BY total DESC LIMIT 10")
    top_asn = db_rows("SELECT COALESCE(asn,'unknown') AS asn, COUNT(*) AS total FROM scan_results GROUP BY asn ORDER BY total DESC LIMIT 10")
    active = db_rows("SELECT active, COUNT(*) AS total FROM scan_results GROUP BY active")
    forms = db_rows("SELECT COUNT(*) AS total FROM scan_results WHERE formularios_detectados > 0")[0]
    false_positives = db_rows("SELECT COUNT(*) AS total FROM scan_results WHERE classification='Falso positivo' OR case_status='Falso positivo'")[0]
    weak_email = db_rows("SELECT COUNT(*) AS total FROM scan_results WHERE email_security_json LIKE '%\"status\": \"weak\"%'")[0]
    visual_high = db_rows("SELECT COUNT(*) AS total FROM scan_results WHERE visual_similarity >= 85")[0]
    kits = db_rows("SELECT COUNT(*) AS total FROM scan_results WHERE phishing_kit_json LIKE '%\"matched\": true%'")[0]
    active_campaigns = db_rows("SELECT COUNT(*) AS total FROM campaigns WHERE status IN ('Nueva','En analisis','Confirmada','Reportada','En takedown')")[0]
    return {
        "summary": summary,
        "domains_by_day": by_day,
        "top_hosting": top_hosting,
        "top_asn": top_asn,
        "active_vs_inactive": active,
        "sites_with_forms": forms.get("total", 0),
        "false_positives": false_positives.get("total", 0),
        "weak_email_domains": weak_email.get("total", 0),
        "high_visual_similarity": visual_high.get("total", 0),
        "phishing_kits": kits.get("total", 0),
        "active_campaigns": active_campaigns.get("total", 0),
        "campaigns": campaigns_endpoint()["campaigns"][:10],
    }


@app.get("/phase3/summary")
def phase3_summary() -> dict[str, Any]:
    init_db()
    trustlist_total = len(load_trust_domains())
    tranco_available = TRANCO_PATH.exists()
    intel_owl_configured = bool(os.getenv("INTEL_OWL_URL") and os.getenv("INTEL_OWL_TOKEN"))
    metrics = dashboard_summary()
    recent = db_rows(
        """
        SELECT id, dominio_sospechoso, risk_score, risk_level, visual_similarity,
               tranco_rank, domain_age_days, case_status, classification
        FROM scan_results
        ORDER BY fecha_analisis DESC
        LIMIT 20
        """
    )
    return {
        "scanner_version": SCANNER_VERSION,
        "intel_owl_configured": intel_owl_configured,
        "trustlist_total": trustlist_total,
        "tranco_available": tranco_available,
        "metrics": metrics,
        "recent": recent,
    }


if (ROOT_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=ROOT_DIR / "assets"), name="assets")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(ROOT_DIR / "index.html")

    @app.get("/{path:path}")
    def spa(path: str) -> JSONResponse | FileResponse:
        target = ROOT_DIR / path
        if target.exists() and target.is_file():
            return FileResponse(target)
        return FileResponse(ROOT_DIR / "index.html")

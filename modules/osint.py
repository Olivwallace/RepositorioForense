"""
modules/osint.py — Etapa 3: OSINT enriquecido, modular e extensível

Cobertura:
  - IP: ip-api, IPinfo Lite, AbuseIPDB, VirusTotal, OTX
  - URL: VirusTotal, URLScan, extração de domínio
  - Domínio: RDAP, python-whois, Google DNS JSON API, crt.sh, OTX
  - E-mail: MX / DNS / domínio do e-mail
  - Telefone: Numverify
  - Hash de arquivo: VirusTotal

Observações:
  - Prioriza fontes públicas / sem chave quando possível
  - Usa cache SQLite TTL via core/osint_cache.py
  - Cada função retorna dict isolado, fácil de auditar por perito
"""

import base64
import datetime
import json
import os
import re
import socket
import time
from urllib.parse import urlparse

import requests
import tldextract

from core import osint_cache
from core.custodia import (
    carregar_caso,
    proximo_id,
    salvar_derivado,
    registrar_artefatos,
    agora_iso,
)
from config.settings import (
    VIRUSTOTAL_API_KEY,
    ABUSEIPDB_API_KEY,
    IPINFO_TOKEN,
    URLSCAN_API_KEY,
    WHOISXML_API_KEY,
    NUMVERIFY_API_KEY,
    API_TIMEOUT,
    VERSAO_PIPELINE,
)

try:
    import whois as pywhois
    WHOIS_OK = True
except Exception:
    WHOIS_OK = False

try:
    import dns.resolver
    DNSPYTHON_OK = True
except Exception:
    DNSPYTHON_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# Helpers HTTP / normalização
# ══════════════════════════════════════════════════════════════════════════════

UA = {
    "User-Agent": "PipelineForenseTCC/3.0 (+OSINT investigativo acadêmico)"
}


def _sleep(segundos: float = 0.35):
    time.sleep(segundos)


def _get_json(url: str, headers: dict | None = None, params: dict | None = None) -> dict:
    try:
        h = dict(UA)
        if headers:
            h.update(headers)
        r = requests.get(url, headers=h, params=params, timeout=API_TIMEOUT)
        ct = r.headers.get("Content-Type", "")
        if r.status_code != 200:
            return {"_http": r.status_code, "_body": r.text[:300]}
        if "json" in ct.lower():
            return r.json()
        return {"_texto": r.text[:1000]}
    except Exception as e:
        return {"_erro": str(e)}


def _post_json(url: str, headers: dict | None = None, payload: dict | None = None) -> dict:
    try:
        h = dict(UA)
        if headers:
            h.update(headers)
        r = requests.post(url, headers=h, json=payload or {}, timeout=API_TIMEOUT)
        ct = r.headers.get("Content-Type", "")
        if r.status_code not in (200, 201):
            return {"_http": r.status_code, "_body": r.text[:300]}
        if "json" in ct.lower():
            return r.json()
        return {"_texto": r.text[:1000]}
    except Exception as e:
        return {"_erro": str(e)}


def _normalize_domain(value: str) -> str:
    value = (value or "").strip().lower()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        parsed = urlparse(value)
        host = parsed.netloc.lower()
    else:
        host = value.split("/")[0].lower()
    host = host.split("@")[-1].split(":")[0].strip(".")
    ext = tldextract.extract(host)
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def _extract_domain_from_email(email: str) -> str:
    email = (email or "").strip().lower()
    return email.split("@", 1)[1] if "@" in email else ""


def _normalize_phone(numero: str) -> str:
    return re.sub(r"\D", "", numero or "")


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _domain_age_days(criado_em: str | datetime.datetime | None) -> int | None:
    if not criado_em:
        return None
    try:
        if isinstance(criado_em, datetime.datetime):
            dt = criado_em
        else:
            txt = str(criado_em)[:10]
            dt = datetime.datetime.fromisoformat(txt)
        return (datetime.datetime.now() - dt).days
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# Score / risco
# ══════════════════════════════════════════════════════════════════════════════

def _score_from_dict(d: dict) -> float:
    score = 0.0

    score += (d.get("abuseipdb_score", 0) or 0) / 100.0
    score += min((d.get("vt_malicioso", 0) or 0) * 0.20, 1.0)
    score += min((d.get("arquivo_vt_malicioso", 0) or 0) * 0.20, 1.0)
    score += min((d.get("otx_pulses", 0) or 0) * 0.10, 0.5)

    if d.get("dominio_recente"):
        score += 0.30
    if d.get("mx_inexistente"):
        score += 0.20
    if d.get("dnssec_ad") is False:
        score += 0.05

    tipo = (d.get("tipo", "") or "").upper()
    if "PROXY" in tipo:
        score += 0.30
    if "HOSTING" in tipo:
        score += 0.20
    if d.get("voip"):
        score += 0.20

    return round(min(score, 1.0), 4)


def _risco(score: float) -> str:
    if score >= 0.80:
        return "crítico"
    if score >= 0.60:
        return "alto"
    if score >= 0.30:
        return "médio"
    return "baixo"


# ══════════════════════════════════════════════════════════════════════════════
# IP — fontes
# ══════════════════════════════════════════════════════════════════════════════

def ip_from_ip_api(ip: str) -> dict:
    d = _get_json(
        f"http://ip-api.com/json/{ip}",
        params={"fields": "status,country,city,regionName,isp,org,as,proxy,hosting,mobile"}
    )
    if d.get("status") != "success":
        return {}
    flags = [x for x, v in [("PROXY", d.get("proxy")), ("HOSTING", d.get("hosting")), ("MOBILE", d.get("mobile"))] if v]
    return {
        "pais": d.get("country", ""),
        "cidade": d.get("city", ""),
        "regiao": d.get("regionName", ""),
        "isp": d.get("isp", ""),
        "org": d.get("org", ""),
        "asn_ip_api": d.get("as", ""),
        "tipo": ", ".join(flags) or "Residencial",
    }


def ip_from_ipinfo(ip: str) -> dict:
    if not IPINFO_TOKEN:
        return {}
    d = _get_json(f"https://api.ipinfo.io/lite/{ip}", params={"token": IPINFO_TOKEN})
    return {
        "asn": d.get("asn", ""),
        "as_name": d.get("as_name", ""),
        "as_domain": d.get("as_domain", ""),
        "pais_ipinfo": d.get("country", ""),
        "continent": d.get("continent", ""),
    }


def ip_from_abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_API_KEY:
        return {}
    d = _get_json(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
    )
    data = d.get("data", {})
    return {
        "abuseipdb_score": data.get("abuseConfidenceScore", 0),
        "abuseipdb_denuncias": data.get("totalReports", 0),
        "abuseipdb_ultimo_reporte": data.get("lastReportedAt", ""),
    }


def ip_from_virustotal(ip: str) -> dict:
    if not VIRUSTOTAL_API_KEY:
        return {}
    d = _get_json(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    stats = d.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "vt_malicioso": stats.get("malicious", 0),
        "vt_suspeito": stats.get("suspicious", 0),
    }


def ip_from_otx(ip: str) -> dict:
    d = _get_json(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general")
    pulse_info = d.get("pulse_info", {}) if isinstance(d, dict) else {}
    pulses = pulse_info.get("count", 0) or len(pulse_info.get("pulses", []) or [])
    return {
        "otx_pulses": pulses,
        "otx_reputation": d.get("reputation", 0) if isinstance(d, dict) else 0,
    }


def consultar_ip(ip: str) -> dict:
    c = osint_cache.get("ip", ip)
    if c:
        return {**c, "_cache": True}

    r = {"ip": ip}
    r.update(ip_from_ip_api(ip))
    _sleep()
    r.update(ip_from_ipinfo(ip))
    _sleep()
    r.update(ip_from_abuseipdb(ip))
    _sleep()
    r.update(ip_from_virustotal(ip))
    _sleep()
    r.update(ip_from_otx(ip))

    score = _score_from_dict(r)
    r["score_osint"] = score
    r["risco"] = _risco(score)

    osint_cache.set("ip", ip, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# URL — fontes
# ══════════════════════════════════════════════════════════════════════════════

def url_from_virustotal(url: str) -> dict:
    if not VIRUSTOTAL_API_KEY:
        return {}
    d = _get_json(
        f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(url)}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    attrs = d.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "vt_malicioso": stats.get("malicious", 0),
        "vt_suspeito": stats.get("suspicious", 0),
        "vt_categories": attrs.get("categories", {}),
        "vt_last_final_url": attrs.get("last_final_url", ""),
    }


def url_from_urlscan_submit(url: str) -> dict:
    if not URLSCAN_API_KEY:
        return {}
    d = _post_json(
        "https://urlscan.io/api/v1/scan/",
        headers={"API-Key": URLSCAN_API_KEY, "Content-Type": "application/json"},
        payload={"url": url, "visibility": "public"},
    )
    return {
        "urlscan_uuid": d.get("uuid", ""),
        "urlscan_result": d.get("result", ""),
        "urlscan_api": d.get("api", ""),
        "urlscan_message": d.get("message", ""),
    }


def url_from_urlscan_search(url: str) -> dict:
    # pesquisa pública; útil mesmo sem submeter scan
    q = f'page.url:"{url}" OR task.url:"{url}"'
    d = _get_json("https://urlscan.io/api/v1/search/", params={"q": q, "size": 1})
    results = d.get("results", []) if isinstance(d, dict) else []
    if not results:
        return {}
    top = results[0]
    page = top.get("page", {})
    task = top.get("task", {})
    verdicts = top.get("verdicts", {})
    return {
        "urlscan_search_uuid": task.get("uuid", ""),
        "urlscan_search_time": task.get("time", ""),
        "urlscan_page_title": page.get("title", ""),
        "urlscan_malicious": verdicts.get("overall", {}).get("malicious", False),
    }


def consultar_url(url: str) -> dict:
    c = osint_cache.get("url", url)
    if c:
        return {**c, "_cache": True}

    dom = _normalize_domain(url)
    r = {"url": url, "dominio": dom}

    r.update(url_from_virustotal(url))
    _sleep()
    r.update(url_from_urlscan_search(url))
    _sleep()
    r.update(url_from_urlscan_submit(url))
    _sleep()

    # anexa visão de domínio
    if dom:
        r["dominio_detalhes"] = consultar_dominio(dom)

    score = _score_from_dict(r)
    if isinstance(r.get("dominio_detalhes"), dict):
        score = max(score, r["dominio_detalhes"].get("score_osint", 0.0))

    r["score_osint"] = round(min(score, 1.0), 4)
    r["risco"] = _risco(r["score_osint"])

    osint_cache.set("url", url, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# Domínio — fontes
# ══════════════════════════════════════════════════════════════════════════════

def domain_from_whoisxml(domain: str) -> dict:
    if not WHOISXML_API_KEY:
        return {}
    d = _get_json(
        "https://www.whoisxmlapi.com/whoisserver/WhoisService",
        params={"apiKey": WHOISXML_API_KEY, "domainName": domain, "outputFormat": "JSON"},
    )
    reg = d.get("WhoisRecord", {})
    criado = reg.get("createdDate", "")
    idade = _domain_age_days(criado)
    return {
        "whois_registrante": reg.get("registrant", {}).get("organization", ""),
        "whois_criado_em": criado,
        "dominio_idade_dias": idade,
        "dominio_recente": 1 if idade is not None and idade < 180 else 0,
        "registrar": reg.get("registrarName", ""),
    }


def domain_from_pythonwhois(domain: str) -> dict:
    if not WHOIS_OK:
        return {}
    try:
        w = pywhois.whois(domain)
        criado = w.creation_date
        if isinstance(criado, list):
            criado = criado[0]
        idade = _domain_age_days(criado)
        return {
            "whois_registrante": str(getattr(w, "org", "") or ""),
            "whois_criado_em": criado.isoformat() if isinstance(criado, datetime.datetime) else str(criado or ""),
            "dominio_idade_dias": idade,
            "dominio_recente": 1 if idade is not None and idade < 180 else 0,
            "registrar": str(getattr(w, "registrar", "") or ""),
        }
    except Exception:
        return {}


def domain_from_rdap(domain: str) -> dict:
    # bootstrap via ICANN
    d = _get_json("https://rdap.org/domain/" + domain)
    entities = d.get("entities", []) if isinstance(d, dict) else []
    nameservers = d.get("nameservers", []) if isinstance(d, dict) else []
    eventos = d.get("events", []) if isinstance(d, dict) else []

    criado = ""
    for ev in eventos:
        if ev.get("eventAction") in ("registration", "registered"):
            criado = ev.get("eventDate", "")
            break

    idade = _domain_age_days(criado)

    return {
        "rdap_handle": d.get("handle", "") if isinstance(d, dict) else "",
        "rdap_status": d.get("status", []) if isinstance(d, dict) else [],
        "rdap_entities_count": len(entities),
        "rdap_nameservers": [ns.get("ldhName", "") for ns in nameservers[:10]],
        "rdap_criado_em": criado,
        "dominio_idade_dias": idade if idade is not None else None,
        "dominio_recente": 1 if idade is not None and idade < 180 else 0,
    }


def domain_from_dns_google(domain: str) -> dict:
    a = _get_json("https://dns.google/resolve", params={"name": domain, "type": "A"})
    mx = _get_json("https://dns.google/resolve", params={"name": domain, "type": "MX"})
    ns = _get_json("https://dns.google/resolve", params={"name": domain, "type": "NS"})

    answers_a = a.get("Answer", []) if isinstance(a, dict) else []
    answers_mx = mx.get("Answer", []) if isinstance(mx, dict) else []
    answers_ns = ns.get("Answer", []) if isinstance(ns, dict) else []

    return {
        "dns_a": [x.get("data", "") for x in answers_a[:10]],
        "dns_mx": [x.get("data", "") for x in answers_mx[:10]],
        "dns_ns": [x.get("data", "") for x in answers_ns[:10]],
        "mx_inexistente": 1 if len(answers_mx) == 0 else 0,
        "dnssec_ad": a.get("AD") if isinstance(a, dict) else None,
        "dns_status": a.get("Status") if isinstance(a, dict) else None,
    }


def domain_from_crtsh(domain: str) -> dict:
    # CT logs públicos; útil para subdomínios históricos
    d = _get_json("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
    if not isinstance(d, list):
        return {}
    subs = set()
    for row in d[:500]:
        for item in str(row.get("name_value", "")).splitlines():
            item = item.strip().lstrip("*.").lower()
            if item.endswith(domain):
                subs.add(item)
    return {
        "subdominios_ct": sorted(subs)[:100],
        "subdominios_ct_total": len(subs),
    }


def domain_from_otx(domain: str) -> dict:
    d = _get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general")
    pulse_info = d.get("pulse_info", {}) if isinstance(d, dict) else {}
    pulses = pulse_info.get("count", 0) or len(pulse_info.get("pulses", []) or [])
    return {
        "otx_pulses": pulses,
        "otx_reputation": d.get("reputation", 0) if isinstance(d, dict) else 0,
        "otx_geo": d.get("geo", {}) if isinstance(d, dict) else {},
    }


def domain_dns_local(domain: str) -> dict:
    r = {"dns_ip_local": ""}
    try:
        r["dns_ip_local"] = socket.gethostbyname(domain)
    except Exception:
        pass
    return r


def consultar_dominio(domain: str) -> dict:
    domain = _normalize_domain(domain)
    if not domain:
        return {}

    c = osint_cache.get("dom", domain)
    if c:
        return {**c, "_cache": True}

    r = {"dominio": domain}

    # Ordem: públicas/locais primeiro
    r.update(domain_from_rdap(domain))
    _sleep()
    r.update(domain_from_dns_google(domain))
    _sleep()
    r.update(domain_dns_local(domain))
    _sleep()
    r.update(domain_from_crtsh(domain))
    _sleep()
    r.update(domain_from_otx(domain))
    _sleep()

    # keyed / fallback
    extra_whois = domain_from_whoisxml(domain)
    if not extra_whois:
        extra_whois = domain_from_pythonwhois(domain)
    r.update(extra_whois)

    score = _score_from_dict(r)
    r["score_osint"] = score
    r["risco"] = _risco(score)

    osint_cache.set("dom", domain, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# E-mail
# ══════════════════════════════════════════════════════════════════════════════

def email_dns_mx_local(domain: str) -> dict:
    if not DNSPYTHON_OK:
        return {}
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mxs = sorted([str(r.exchange).rstrip(".") for r in answers])
        return {"mx_hosts_local": mxs, "mx_inexistente": 1 if len(mxs) == 0 else 0}
    except Exception:
        return {"mx_hosts_local": [], "mx_inexistente": 1}


def consultar_email(email: str) -> dict:
    c = osint_cache.get("email", email)
    if c:
        return {**c, "_cache": True}

    domain = _extract_domain_from_email(email)
    r = {
        "email": email,
        "dominio_email": domain,
    }

    if domain:
        r.update(email_dns_mx_local(domain))
        _sleep()
        r["dominio_detalhes"] = consultar_dominio(domain)

    score = _score_from_dict(r)
    if isinstance(r.get("dominio_detalhes"), dict):
        score = max(score, r["dominio_detalhes"].get("score_osint", 0.0))

    r["score_osint"] = round(min(score, 1.0), 4)
    r["risco"] = _risco(r["score_osint"])

    osint_cache.set("email", email, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# Telefone
# ══════════════════════════════════════════════════════════════════════════════

def phone_from_numverify(numero: str) -> dict:
    if not NUMVERIFY_API_KEY:
        return {}
    d = _get_json(
        "http://apilayer.net/api/validate",
        params={
            "access_key": NUMVERIFY_API_KEY,
            "number": _normalize_phone(numero),
            "country_code": "BR",
            "format": 1,
        },
    )
    return {
        "valido": d.get("valid", False),
        "operadora": d.get("carrier", ""),
        "tipo": d.get("line_type", ""),
        "voip": d.get("line_type", "") == "voip",
        "internacional": d.get("international_format", ""),
        "local": d.get("local_format", ""),
        "pais_numverify": d.get("country_name", ""),
    }


def consultar_telefone(numero: str) -> dict:
    c = osint_cache.get("tel", numero)
    if c:
        return {**c, "_cache": True}

    r = {"numero": numero}
    r.update(phone_from_numverify(numero))

    score = _score_from_dict(r)
    r["score_osint"] = score
    r["risco"] = _risco(score)

    osint_cache.set("tel", numero, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# Hash de arquivo
# ══════════════════════════════════════════════════════════════════════════════

def hash_from_virustotal(sha256_hash: str) -> dict:
    if not VIRUSTOTAL_API_KEY:
        return {}
    d = _get_json(
        f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    attrs = d.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "arquivo_vt_malicioso": stats.get("malicious", 0),
        "arquivo_vt_suspeito": stats.get("suspicious", 0),
        "arquivo_nome_vt": attrs.get("meaningful_name", ""),
        "arquivo_tipo_vt": attrs.get("type_description", ""),
        "arquivo_primeira_submissao": attrs.get("first_submission_date", ""),
    }


def consultar_hash_arquivo(sha256_hash: str) -> dict:
    c = osint_cache.get("hash", sha256_hash)
    if c:
        return {**c, "_cache": True}

    r = {"sha256": sha256_hash}
    r.update(hash_from_virustotal(sha256_hash))

    score = _score_from_dict(r)
    r["score_osint"] = score
    r["risco"] = _risco(score)

    osint_cache.set("hash", sha256_hash, r)
    return r


# ══════════════════════════════════════════════════════════════════════════════
# Persistência
# ══════════════════════════════════════════════════════════════════════════════

def _salvar_categoria(raiz: str, categoria: str, dados: dict, ids_base: str):
    if not dados:
        return
    id_n, _ = proximo_id(raiz)
    reg = salvar_derivado(
        raiz=raiz,
        conteudo=json.dumps({"gerado_em": agora_iso(), "dados": dados}, ensure_ascii=False, indent=2, default=str),
        nome_arquivo=f"{id_n}_osint_{categoria}.json",
        subpasta="etapa3_osint",
        id_artefato=id_n,
        etapa="Etapa 3 — OSINT",
        descricao=f"OSINT {categoria}",
        derivado_de=ids_base,
        ferramenta=f"modules/osint.py v{VERSAO_PIPELINE}",
    )
    registrar_artefatos(raiz, [reg])


# ══════════════════════════════════════════════════════════════════════════════
# Execução pública
# ══════════════════════════════════════════════════════════════════════════════

def executar(raiz: str, entidades: dict) -> dict:
    osint_cache.limpar_expirados()
    st = osint_cache.stats()
    print(f"  Cache: {st['validos']} válidas / {st['total']} total")

    ids_base = ", ".join(entidades.get("_ids_base", []))
    resultados = {
        "ips": {},
        "urls": {},
        "dominios": {},
        "emails": {},
        "telefones": {},
        "hashes": {},
    }

    # IPs
    for ip in entidades.get("ips", [])[:20]:
        print(f"    IP → {ip}...", end="", flush=True)
        r = consultar_ip(ip)
        resultados["ips"][ip] = r
        print(r.get("risco", "?").upper())

    # URLs
    urls = list(set(entidades.get("urls", []) + entidades.get("links_html", [])))[:20]
    for url in urls:
        print(f"    URL → {url[:70]}...", end="", flush=True)
        r = consultar_url(url)
        resultados["urls"][url] = r
        print(r.get("risco", "?").upper())

    # Domínios derivados de URLs + e-mails
    dominios = set()
    for url in urls:
        dom = _normalize_domain(url)
        if dom:
            dominios.add(dom)
    for email in entidades.get("emails", []):
        dom = _extract_domain_from_email(email)
        if dom:
            dominios.add(dom)

    for dom in sorted(dominios)[:20]:
        print(f"    DOM → {dom}...", end="", flush=True)
        r = consultar_dominio(dom)
        resultados["dominios"][dom] = r
        print(r.get("risco", "?").upper())

    # E-mails
    for email in entidades.get("emails", [])[:20]:
        print(f"    E-MAIL → {email}...", end="", flush=True)
        r = consultar_email(email)
        resultados["emails"][email] = r
        print(r.get("risco", "?").upper())

    # Telefones
    for tel in entidades.get("telefones", [])[:10]:
        print(f"    TEL → {tel}...", end="", flush=True)
        r = consultar_telefone(tel)
        resultados["telefones"][tel] = r
        print(r.get("risco", "?").upper())

    # Hashes dos artefatos primários
    caso = carregar_caso(raiz)
    for arf in caso.get("artefatos_primarios", []):
        sha = arf.get("hash_sha256", "")
        if not sha:
            continue
        print(f"    HASH → {sha[:16]}...", end="", flush=True)
        r = consultar_hash_arquivo(sha)
        resultados["hashes"][sha] = r
        print(r.get("risco", "?").upper())

    # Persistência por categoria
    for categoria, dados in resultados.items():
        _salvar_categoria(raiz, categoria, dados, ids_base)

    print("  OSINT concluído.")
    return resultados
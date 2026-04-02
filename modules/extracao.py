"""
modules/extracao.py — Etapa 2: Pré-processamento e Extração de Entidades

Fluxo:
  1. Delega leitura para o parser correto (parsers/)
  2. Extrai entidades via regex forenses
  3. Complementa com spaCy NER (pt_core_news_sm)
  4. Normaliza chaves PIX e valida linha digitável de boleto
  5. Deriva domínios de URLs, e-mails e links HTML
  6. Salva JSON estruturado e registra na cadeia de custódia

Importante:
- NÃO anonimiza aqui
- A anonimização deve ocorrer apenas no envio para IA/LLM externo
"""

import json
import os
import re

import parsers as parser_router
from core.custodia import (
    proximo_id,
    salvar_derivado,
    registrar_artefatos,
    agora_iso,
)
from config.settings import VERSAO_PIPELINE

try:
    import spacy
    _NLP = spacy.load("pt_core_news_sm")
    SPACY_OK = True
except Exception:
    SPACY_OK = False
    _NLP = None

try:
    import tldextract
    TLDEXTRACT_OK = True
except Exception:
    TLDEXTRACT_OK = False


# ── Padrões regex forenses ────────────────────────────────────────────────────
PADROES = {
    # IPv4 público/externo mais comum; evita faixas locais principais
    "ips_v4": r"\b(?!127\.)(?!10\.)(?!192\.168\.)(?!172\.(?:1[6-9]|2\d|3[0-1])\.)(?:\d{1,3}\.){3}\d{1,3}\b",

    # IPv6 pragmático para headers e logs
    "ips_v6": r"""(?ix)
(?<![0-9A-Fa-f:])
(?:
    (?:[0-9A-F]{1,4}:){7}[0-9A-F]{1,4} |
    (?:[0-9A-F]{1,4}:){1,7}: |
    (?:[0-9A-F]{1,4}:){1,6}:[0-9A-F]{1,4} |
    (?:[0-9A-F]{1,4}:){1,5}(?::[0-9A-F]{1,4}){1,2} |
    (?:[0-9A-F]{1,4}:){1,4}(?::[0-9A-F]{1,4}){1,3} |
    (?:[0-9A-F]{1,4}:){1,3}(?::[0-9A-F]{1,4}){1,4} |
    (?:[0-9A-F]{1,4}:){1,2}(?::[0-9A-F]{1,4}){1,5} |
    [0-9A-F]{1,4}:(?:(?::[0-9A-F]{1,4}){1,6}) |
    :(?:(?::[0-9A-F]{1,4}){1,7}|:) |
    fe80:(?::[0-9A-F]{0,4}){0,4}%[0-9A-Z]+ |
    ::(?:ffff(?::0{1,4}){0,1}:){0,1}
        (?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}
        (?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d) |
    (?:[0-9A-F]{1,4}:){1,4}:
        (?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}
        (?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)
)
(?![0-9A-Fa-f:])
""",

    "urls": r"https?://[^\s\"'<>\]\[)]+",

    # domínio puro sem protocolo
    "dominios": r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",

    "emails": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    "telefones": r"(?:\+55\s?)?(?:\(?\d{2}\)?[\s-]?)?(?:9?\d{4,5})[\s-]?\d{4}",
    "pix_uuid": r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    "pix_cpf": r"\b\d{3}[\.\s]?\d{3}[\.\s]?\d{3}[-\s]?\d{2}\b",
    "pix_cnpj": r"\b\d{2}[\.\s]?\d{3}[\.\s]?\d{3}[\/\s]?\d{4}[-\s]?\d{2}\b",
    "valores_brl": r"R\$\s?\d{1,3}(?:\.\d{3})*(?:,\d{2})?",
    "e2e_ids": r"\bE\d{8,}[A-Za-z0-9]{10,}\b",
    "boleto": r"\d{5}[\.\s]\d{5}\s\d{5}[\.\s]\d{6}\s\d{5}[\.\s]\d{6}\s\d\s\d{14}",
}


# ── Helpers regex / normalização ─────────────────────────────────────────────

def _normalizar_dominio(d: str) -> str:
    return d.strip().lower().strip(".,;:()[]{}<>\"'")


def _extrair_regex_simples(texto: str) -> dict:
    return {
        k: list(set(re.findall(v, texto, re.IGNORECASE)))
        for k, v in PADROES.items()
    }


def _derivar_dominios_de_urls_emails(urls: list[str], emails: list[str], links_html: list[str]) -> list[str]:
    dominios = set()

    if TLDEXTRACT_OK:
        for u in (urls or []) + (links_html or []):
            try:
                ext = tldextract.extract(u)
                if ext.suffix:
                    dominios.add(f"{ext.domain}.{ext.suffix}".lower())
            except Exception:
                pass

    for e in emails or []:
        if "@" in e:
            dominios.add(e.split("@", 1)[1].lower())

    return sorted(dominios)


def _filtrar_dominios(dominios: list[str], urls: list[str], emails: list[str], links_html: list[str]) -> list[str]:
    dominios_regex = set()
    for d in dominios or []:
        dn = _normalizar_dominio(d)
        if not dn:
            continue
        if "." not in dn:
            continue
        if dn.replace(".", "").isdigit():
            continue
        dominios_regex.add(dn)

    dominios_derivados = set(_derivar_dominios_de_urls_emails(urls, emails, links_html))
    return sorted(dominios_regex.union(dominios_derivados))


def _extrair_regex(texto: str, extras: dict | None = None) -> dict:
    extras = extras or {}
    entidades = _extrair_regex_simples(texto)

    urls = entidades.get("urls", [])
    emails = entidades.get("emails", [])
    links_html = extras.get("links", []) or []

    entidades["dominios"] = _filtrar_dominios(
        entidades.get("dominios", []),
        urls,
        emails,
        links_html,
    )

    # consolida IPs em campo único
    entidades["ips"] = sorted(set(
        entidades.get("ips_v4", []) + entidades.get("ips_v6", [])
    ))

    return entidades


def _extrair_spacy(texto: str) -> dict:
    if not SPACY_OK or not _NLP:
        return {}

    doc = _NLP(texto[:50000])
    entidades: dict = {}

    for ent in doc.ents:
        chave = f"nlp_{ent.label_}"
        entidades.setdefault(chave, [])
        if ent.text not in entidades[chave]:
            entidades[chave].append(ent.text)

    return entidades


def _normalizar_pix_cpf(chaves: list[str]) -> list[str]:
    return [re.sub(r"\D", "", c) for c in chaves if len(re.sub(r"\D", "", c)) == 11]


def _normalizar_pix_cnpj(chaves: list[str]) -> list[str]:
    return [re.sub(r"\D", "", c) for c in chaves if len(re.sub(r"\D", "", c)) == 14]


def _validar_boleto(linha: str) -> dict:
    digitos = re.sub(r"\D", "", linha)
    if len(digitos) not in (47, 48):
        return {"valido": False, "motivo": "comprimento incorreto"}

    banco = digitos[:3]
    try:
        valor = float(digitos[37:47]) / 100
    except Exception:
        valor = 0.0

    return {
        "valido": True,
        "banco_codigo": banco,
        "valor_brl": valor,
    }


def _texto_classificacao_do_parse(resultado_parse: dict) -> str:
    extras = resultado_parse.get("extras", {}) or {}
    return extras.get("texto_classificacao", "") or resultado_parse.get("texto", "")


def _agregar(entidades_agg: dict, ents_regex: dict, ents_nlp: dict, extras: dict, id_artefato: str):
    for k, v in ents_regex.items():
        entidades_agg.setdefault(k, set()).update(v)

    for k, v in ents_nlp.items():
        entidades_agg.setdefault(k, set()).update(v)

    entidades_agg.setdefault("qrcodes", set()).update(extras.get("qrcodes", []))
    entidades_agg.setdefault("links_html", set()).update(extras.get("links", []))
    entidades_agg.setdefault("_ids_base", []).append(id_artefato)


# ── Função pública ────────────────────────────────────────────────────────────

def executar(raiz: str) -> dict:
    """
    Etapa 2 completa.
    Lê caso.json, processa todos os artefatos primários,
    registra artefatos derivados na cadeia de custódia.
    """
    from core.custodia import carregar_caso

    caso = carregar_caso(raiz)

    entidades_agg: dict = {k: set() for k in PADROES}
    entidades_agg["ips"] = set()
    entidades_agg["qrcodes"] = set()
    entidades_agg["links_html"] = set()
    entidades_agg["_ids_base"] = []

    for arf in caso.get("artefatos_primarios", []):
        if arf["status"] not in ("OK", "Registrada"):
            continue

        # URL registrada diretamente como artefato primário
        if arf.get("tipo") == "URL":
            entidades_agg["urls"].add(arf["nome_arquivo"])
            continue

        caminho = arf.get("caminho_trabalho", "")
        if not caminho or not os.path.isfile(caminho):
            continue

        print(f"  Extraindo: {arf['id_artefato']} — {os.path.basename(caminho)}")

        # 1. Parse do arquivo
        resultado_parse = parser_router.extrair_texto(caminho)
        texto_bruto = resultado_parse.get("texto", "") or ""
        extras = resultado_parse.get("extras", {}) or {}
        metadados = resultado_parse.get("metadados", {}) or {}

        # 2. Extração regex + spaCy sobre texto bruto
        ents_regex = _extrair_regex(texto_bruto, extras)
        ents_nlp = _extrair_spacy(texto_bruto)

        # 3. Normalização e validação
        ents_regex["pix_cpf"] = _normalizar_pix_cpf(ents_regex.get("pix_cpf", []))
        ents_regex["pix_cnpj"] = _normalizar_pix_cnpj(ents_regex.get("pix_cnpj", []))

        boletos_validados = [
            _validar_boleto(b) for b in ents_regex.get("boleto", [])
        ]

        # 4. Agregação
        _agregar(entidades_agg, ents_regex, ents_nlp, extras, arf["id_artefato"])

        # 5. Salva JSON do artefato
        resultado_final = {
            "arquivo_origem": os.path.basename(caminho),
            "metadados_parse": metadados,
            "texto_bruto_preview": texto_bruto[:1000] + "..." if len(texto_bruto) > 1000 else texto_bruto,
            "texto_classificacao": _texto_classificacao_do_parse(resultado_parse),
            "entidades_regex": ents_regex,
            "entidades_nlp": ents_nlp,
            "extras": {
                "qrcodes": extras.get("qrcodes", []),
                "links_html": extras.get("links", []),
                "scripts_html": extras.get("scripts", []),
                "forms_html": extras.get("forms", []),
                "boletos_validados": boletos_validados,
                "mensagens_wa": extras.get("mensagens", []),
                "cabecalhos_email": extras.get("cabecalhos", {}),
            },
            "gerado_em": agora_iso(),
        }

        id_novo, _ = proximo_id(raiz)
        reg = salvar_derivado(
            raiz=raiz,
            conteudo=json.dumps(resultado_final, ensure_ascii=False, indent=2, default=list),
            nome_arquivo=f"{id_novo}_extracao_{arf['id_artefato']}.json",
            subpasta="etapa2_extracao",
            id_artefato=id_novo,
            etapa="Etapa 2 — Extração",
            descricao=f"Entidades extraídas de {arf['id_artefato']}",
            derivado_de=arf["id_artefato"],
            ferramenta=f"modules/extracao.py v{VERSAO_PIPELINE}",
        )
        registrar_artefatos(raiz, [reg])

    # 6. Serializa e salva JSON agregado
    entidades_serial = {}
    for k, v in entidades_agg.items():
        if isinstance(v, set):
            entidades_serial[k] = sorted(v)
        else:
            entidades_serial[k] = v

    id_agr, _ = proximo_id(raiz)
    reg_agr = salvar_derivado(
        raiz=raiz,
        conteudo=json.dumps({
            "gerado_em": agora_iso(),
            "caso": caso["id_caso"],
            "tipo_caso": caso["tipo_caso"],
            "entidades": entidades_serial,
        }, ensure_ascii=False, indent=2, default=list),
        nome_arquivo=f"{id_agr}_entidades_agregadas.json",
        subpasta="etapa2_extracao",
        id_artefato=id_agr,
        etapa="Etapa 2 — Extração",
        descricao="Entidades agregadas de todos os artefatos",
        derivado_de=", ".join(entidades_agg["_ids_base"]),
        ferramenta=f"modules/extracao.py v{VERSAO_PIPELINE}",
    )
    registrar_artefatos(raiz, [reg_agr])

    total = sum(len(v) for v in entidades_serial.values() if isinstance(v, list))
    print(f"  Extração concluída — {total} entidades agregadas.")
    return entidades_serial
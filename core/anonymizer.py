"""
core/anonymizer.py — Anonimização seletiva para envio à IA / LLM

Importante:
- NÃO altera a evidência local
- NÃO substitui o conteúdo em disco
- Gera apenas uma versão derivada para consumo por IA
- Mantém mapa token -> valor original para rastreabilidade controlada
"""

import hashlib
import json
import re
from dataclasses import dataclass, asdict

from config.settings import VERSAO_PIPELINE

try:
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry, PatternRecognizer
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_anonymizer import AnonymizerEngine
    from presidio_anonymizer.entities import OperatorConfig
    PRESIDIO_OK = True
except ImportError:
    PRESIDIO_OK = False

try:
    import spacy
    _NLP_PT = spacy.load("pt_core_news_sm")
except Exception:
    _NLP_PT = None

try:
    import spacy
    _NLP_EN = spacy.load("en_core_web_sm")
except Exception:
    _NLP_EN = None


# ══════════════════════════════════════════════════════════════════════════════
# Modelos de configuração / retorno
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class PoliticaAnonimizacao:
    cpf: bool = True
    cnpj: bool = True
    email: bool = True
    telefone: bool = True
    nomes: bool = True
    ip: bool = False
    url: bool = False


@dataclass
class ResultadoAnonimizacao:
    texto_anonimizado: str
    mapa_tokens: dict
    estatisticas: dict
    politica: dict
    versao_pipeline: str


# ══════════════════════════════════════════════════════════════════════════════
# Estado interno
# ══════════════════════════════════════════════════════════════════════════════

_ANALYZER_PT = None


# ══════════════════════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════════════════════

def _token(valor: str, prefixo: str) -> str:
    h = hashlib.sha256(valor.encode()).hexdigest()[:6].upper()
    return f"[{prefixo}-{h}]"


def _substituir_regex(texto: str, padrao: str, prefixo: str, mapa: dict, flags=0) -> tuple[str, int]:
    contador = 0

    def repl(m):
        nonlocal contador
        original = m.group(0)
        tok = _token(original, prefixo)
        mapa[tok] = original
        contador += 1
        return tok

    texto = re.sub(padrao, repl, texto, flags=flags)
    return texto, contador


def _get_analyzer_pt():
    global _ANALYZER_PT

    if _ANALYZER_PT is not None:
        return _ANALYZER_PT

    if not PRESIDIO_OK:
        return None

    try:
        from presidio_analyzer import Pattern

        config = {
            "nlp_engine_name": "spacy",
            "models": [
                {"lang_code": "pt", "model_name": "pt_core_news_sm"},
            ],
        }

        provider = NlpEngineProvider(nlp_configuration=config)
        nlp_engine = provider.create_engine()

        registry = RecognizerRegistry(supported_languages=["pt"])

        email_recognizer = PatternRecognizer(
            supported_entity="EMAIL_ADDRESS",
            supported_language="pt",
            patterns=[
                Pattern(
                    name="email_pattern",
                    regex=r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
                    score=0.85,
                )
            ],
            context=["email", "e-mail", "contato", "mensagem"],
        )

        phone_recognizer = PatternRecognizer(
            supported_entity="PHONE_NUMBER",
            supported_language="pt",
            patterns=[
                Pattern(
                    name="phone_br_pattern",
                    regex=r"(?:\+55\s?)?(?:\(?\d{2}\)?\s?)(?:9\s?)?\d{4,5}[\-\s]?\d{4}",
                    score=0.80,
                )
            ],
            context=["telefone", "celular", "contato", "whatsapp"],
        )

        registry.add_recognizer(email_recognizer)
        registry.add_recognizer(phone_recognizer)

        _ANALYZER_PT = AnalyzerEngine(
            registry=registry,
            supported_languages=["pt"],
            nlp_engine=nlp_engine,
        )
        return _ANALYZER_PT

    except Exception as e:
        print(f"  [AVISO] Falha ao configurar Presidio PT: {e}")
        _ANALYZER_PT = None
        return None

# ══════════════════════════════════════════════════════════════════════════════
# Camadas de anonimização
# ══════════════════════════════════════════════════════════════════════════════

def _anonimizar_regex_estruturado(texto: str, politica: PoliticaAnonimizacao, mapa: dict, stats: dict) -> str:
    if politica.cpf:
        texto, n = _substituir_regex(
            texto,
            r"\b\d{3}[\.\s]?\d{3}[\.\s]?\d{3}[-\s]?\d{2}\b",
            "CPF",
            mapa,
        )
        stats["cpf"] = n

    if politica.cnpj:
        texto, n = _substituir_regex(
            texto,
            r"\b\d{2}[\.\s]?\d{3}[\.\s]?\d{3}[\/\s]?\d{4}[-\s]?\d{2}\b",
            "CNPJ",
            mapa,
        )
        stats["cnpj"] = n

    return texto


def _anonimizar_presidio(texto: str, politica: PoliticaAnonimizacao, mapa: dict, stats: dict) -> str:
    analyzer = _get_analyzer_pt()
    if analyzer is None:
        return texto

    entidades = []
    if politica.email:
        entidades.append("EMAIL_ADDRESS")
    if politica.telefone:
        entidades.append("PHONE_NUMBER")

    if not entidades:
        return texto

    try:
        resultados = analyzer.analyze(
            text=texto,
            language="pt",
            entities=entidades,
        )

        if not resultados:
            return texto

        # substituição manual com tokens rastreáveis
        for item in sorted(resultados, key=lambda x: x.start, reverse=True):
            original = texto[item.start:item.end]

            if item.entity_type == "EMAIL_ADDRESS":
                token = _token(original, "EMAIL")
                stats["email"] = stats.get("email", 0) + 1
            elif item.entity_type == "PHONE_NUMBER":
                token = _token(original, "TEL")
                stats["telefone"] = stats.get("telefone", 0) + 1
            else:
                continue

            mapa[token] = original
            texto = texto[:item.start] + token + texto[item.end:]

        return texto

    except Exception as e:
        print(f"  [AVISO] Presidio PT indisponível nesta execução: {e}")
        return texto


def _anonimizar_nomes_spacy(texto: str, politica: PoliticaAnonimizacao, mapa: dict, stats: dict) -> str:
    if not politica.nomes:
        return texto

    spans = []

    if _NLP_PT:
        try:
            doc_pt = _NLP_PT(texto[:10000])
            spans.extend([
                (ent.start_char, ent.end_char, ent.text)
                for ent in doc_pt.ents
                if ent.label_ in ("PER", "PERSON")
            ])
        except Exception:
            pass

    if _NLP_EN:
        try:
            doc_en = _NLP_EN(texto[:10000])
            spans.extend([
                (ent.start_char, ent.end_char, ent.text)
                for ent in doc_en.ents
                if ent.label_ in ("PER", "PERSON")
            ])
        except Exception:
            pass

    vistos = set()
    spans_unicos = []
    for inicio, fim, valor in spans:
        chave = (inicio, fim, valor)
        if chave not in vistos:
            vistos.add(chave)
            spans_unicos.append((inicio, fim, valor))

    for inicio, fim, valor in sorted(spans_unicos, key=lambda x: -x[0]):
        token = _token(valor, "NOME")
        mapa[token] = valor
        texto = texto[:inicio] + token + texto[fim:]
        stats["nomes"] = stats.get("nomes", 0) + 1

    return texto


# ══════════════════════════════════════════════════════════════════════════════
# API pública
# ══════════════════════════════════════════════════════════════════════════════

def anonimizar_texto_para_ia(
    texto: str,
    politica: PoliticaAnonimizacao | None = None,
) -> ResultadoAnonimizacao:
    politica = politica or PoliticaAnonimizacao()
    mapa = {}
    stats = {}

    texto_proc = texto

    texto_proc = _anonimizar_regex_estruturado(texto_proc, politica, mapa, stats)
    texto_proc = _anonimizar_presidio(texto_proc, politica, mapa, stats)
    texto_proc = _anonimizar_nomes_spacy(texto_proc, politica, mapa, stats)

    return ResultadoAnonimizacao(
        texto_anonimizado=texto_proc,
        mapa_tokens=mapa,
        estatisticas=stats,
        politica=asdict(politica),
        versao_pipeline=VERSAO_PIPELINE,
    )


def anonimizar_texto_para_llm(
    texto: str,
    politica: PoliticaAnonimizacao | None = None,
) -> ResultadoAnonimizacao:
    politica = politica or PoliticaAnonimizacao()
    return anonimizar_texto_para_ia(texto, politica)


def resultado_para_json(resultado: ResultadoAnonimizacao) -> str:
    return json.dumps(asdict(resultado), ensure_ascii=False, indent=2)

# ──────────────────────────────────────────────────────────────────────────────
# Compatibilidade com a Etapa 2 atual
# ──────────────────────────────────────────────────────────────────────────────

def anonimizar(texto: str, modo: str = "vitima") -> tuple[str, dict]:
    """
    Adapter compatível com modules/extracao.py.
    Retorna exatamente: (texto_anonimizado, mapa_tokens)
    """
    if modo == "suspeito":
        return texto, {}

    resultado = anonimizar_texto_para_ia(texto)
    return resultado.texto_anonimizado, resultado.mapa_tokens


def mapa_para_json(mapa: dict) -> str:
    """
    Adapter compatível com modules/extracao.py.
    """
    return json.dumps(
        {
            "versao_pipeline": VERSAO_PIPELINE,
            "mapa": mapa,
        },
        ensure_ascii=False,
        indent=2,
    )
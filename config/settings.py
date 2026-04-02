"""
config/settings.py — Pipeline Investigativo Forense v3.0
Todas as constantes centralizadas. Nenhum módulo usa strings hardcoded.
"""

import os
from dotenv import load_dotenv

load_dotenv()

# ── Identidade ────────────────────────────────────────────────────────────────
ANALISTA        = os.getenv("ANALISTA",    "Wallace Freitas Oliveira")
ORIENTADOR      = os.getenv("ORIENTADOR", "Prof. Dr. João Benedito dos Santos Junior")
INSTITUICAO     = os.getenv("INSTITUICAO", "PUC Minas - Campus Coração Eucaristico")
NORMA           = os.getenv("NORMA",       "ABNT-ISO 27037:2013")
VERSAO_PIPELINE = "3.0.0"

# ── API Keys ──────────────────────────────────────────────────────────────────
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY  = os.getenv("ABUSEIPDB_API_KEY",  "")
IPINFO_TOKEN       = os.getenv("IPINFO_TOKEN",        "")
URLSCAN_API_KEY    = os.getenv("URLSCAN_API_KEY",     "")
WHOISXML_API_KEY   = os.getenv("WHOISXML_API_KEY",    "")
NUMVERIFY_API_KEY  = os.getenv("NUMVERIFY_API_KEY",   "")
ANTHROPIC_API_KEY  = os.getenv("ANTHROPIC_API_KEY",   "")

# ── LLM opcional de apoio ─────────────────────────────────────────────────────
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "").lower()
LLM_API_KEY  = os.getenv("LLM_API_KEY", "")
LLM_MODEL    = os.getenv("LLM_MODEL", "")
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "")
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.2"))
LLM_MAX_TOKENS  = int(os.getenv("LLM_MAX_TOKENS",    "2048"))
LLM_TIMEOUT  = 30

# ── Tipos de caso ─────────────────────────────────────────────────────────────
TIPOS_CASO = {
    "1": "Fraude Financeira via PIX",
    "2": "Phishing por E-mail",
    "3": "Golpe via WhatsApp",
    "4": "Fraude via Boleto Bancário",
    "5": "Golpe da Dívida Falsa",
    "6": "Outro",
}

# ── Estrutura de pastas gerada em runtime ─────────────────────────────────────
PASTA_CASOS  = "casos"
SUBPASTAS = [
    "originais", "backup", "trabalho",
    "etapa2_extracao", "etapa3_osint",
    "etapa4_correlacao", "etapa5_ia",
    "etapa6_relatorio",
]

# ── Campos do CSV de cadeia de custódia ───────────────────────────────────────
CAMPOS_CSV = [
    "id_artefato", "etapa_origem", "tipo_artefato", "descricao",
    "nome_arquivo", "caminho_relativo", "derivado_de", "ferramenta",
    "tamanho_bytes", "hash_sha256", "hash_md5",
    "integridade_orig", "integridade_backup",
    "data_hora", "analista", "status", "observacoes",
]

# ── Configurações de API ──────────────────────────────────────────────────────
API_TIMEOUT     = 12
OSINT_CACHE_TTL = 86400   # 24 horas

# ── Modelo IA ─────────────────────────────────────────────────────────────────
BERT_MODEL   = os.getenv("BERT_MODEL", "MoritzLaurer/mDeBERTa-v3-base-mnli-xnli")
BERT_MAX_LEN = 512
LIME_N_FEATURES = 6
LIME_N_SAMPLES  = 20

LABELS_IA = ["phishing", "fraude financeira", "engenharia social", "legítimo"]

# ── Score unificado (pesos finais) ────────────────────────────────────────────
PESO_BERT        = 0.45
PESO_OSINT       = 0.40
PESO_HEURISTICAS = 0.15


# ── Gatilhos de engenharia social ─────────────────────────────────────────────
GATILHOS_URGENCIA = [
    "urgente", "imediatamente", "bloqueado", "suspenso", "prazo",
    "vence hoje", "agora mesmo", "últimas horas", "30 minutos",
    "ação imediata", "antes que", "expira",
]
GATILHOS_AUTORIDADE = [
    "banco central", "banco", "receita federal", "serasa", "spc",
    "tribunal", "delegado", "policia", "juiz", "governo", "caixa",
    "anatel", "detran", "inss", "correios",
]
GATILHOS_AMEACA = [
    "bloqueio", "negativado", "cpf bloqueado", "processo", "débito",
    "mandado", "dívida", "ação judicial", "protesto", "penalidade",
    "nome sujo", "cadastro negativo",
]

# ── Extensões suportadas por parser ───────────────────────────────────────────
EXT_TEXTO  = {".txt", ".log", ".csv"}
EXT_EMAIL  = {".eml", ".msg"}
EXT_PDF    = {".pdf"}
EXT_HTML   = {".html", ".htm"}
EXT_IMAGEM = {".png", ".jpg", ".jpeg", ".bmp", ".tiff", ".webp"}

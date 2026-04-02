"""
core/custodia.py — Cadeia de custódia ABNT-ISO 27037:2013
Módulo central compartilhado por todas as etapas.
"""

import os, csv, json, hashlib, shutil, datetime
from config.settings import CAMPOS_CSV, ANALISTA, VERSAO_PIPELINE


def agora_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")

def agora_display():
    return datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")

def agora_id():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


# ── Hashes ────────────────────────────────────────────────────────────────────
def calcular_hashes(caminho: str) -> tuple[str, str]:
    sha256, md5 = hashlib.sha256(), hashlib.md5()
    with open(caminho, "rb") as f:
        while bloco := f.read(8192):
            sha256.update(bloco)
            md5.update(bloco)
    return sha256.hexdigest(), md5.hexdigest()

def verificar_integridade(caminho: str, sha256_esperado: str) -> bool:
    real, _ = calcular_hashes(caminho)
    return real == sha256_esperado


# ── CSV de custódia ───────────────────────────────────────────────────────────
def csv_path(raiz: str) -> str:
    return os.path.join(raiz, "cadeia_custodia.csv")

def caso_json_path(raiz: str) -> str:
    return os.path.join(raiz, "caso.json")

def ler_registros(raiz: str) -> list[dict]:
    p = csv_path(raiz)
    if not os.path.isfile(p):
        return []
    with open(p, "r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def _salvar_todos(raiz: str, registros: list[dict]):
    with open(csv_path(raiz), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CAMPOS_CSV, extrasaction="ignore")
        w.writeheader()
        w.writerows(registros)

def registrar_artefatos(raiz: str, novos: list[dict]):
    """Acrescenta novos registros sem sobrescrever os existentes."""
    _salvar_todos(raiz, ler_registros(raiz) + novos)
    _atualizar_seq(raiz)


# ── IDs sequenciais ───────────────────────────────────────────────────────────
def proximo_id(raiz: str) -> tuple[str, int]:
    p = caso_json_path(raiz)
    if os.path.isfile(p):
        with open(p, "r", encoding="utf-8") as f:
            seq = json.load(f).get("proximo_arf_seq", 1)
    else:
        regs = ler_registros(raiz)
        seqs = [int(r["id_artefato"].split("-")[1])
                for r in regs if r.get("id_artefato","").startswith("ARF-")]
        seq = max(seqs) + 1 if seqs else 1
    return f"ARF-{seq:03d}", seq

def _atualizar_seq(raiz: str):
    p = caso_json_path(raiz)
    if not os.path.isfile(p):
        return
    with open(p, "r", encoding="utf-8") as f:
        dados = json.load(f)
    regs = ler_registros(raiz)
    seqs = [int(r["id_artefato"].split("-")[1])
            for r in regs if r.get("id_artefato","").startswith("ARF-")]
    dados["proximo_arf_seq"] = max(seqs) + 1 if seqs else 1
    with open(p, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)


# ── Construtor de registro ────────────────────────────────────────────────────
def novo_registro(
    id_artefato: str, etapa: str, tipo: str, descricao: str,
    nome_arquivo: str, caminho_relativo: str,
    derivado_de: str = "", ferramenta: str = "",
    tamanho: int = 0, sha256: str = "", md5: str = "",
    int_orig: str = "", int_backup: str = "",
    status: str = "OK", observacoes: str = "",
) -> dict:
    return {
        "id_artefato"       : id_artefato,
        "etapa_origem"      : etapa,
        "tipo_artefato"     : tipo,
        "descricao"         : descricao,
        "nome_arquivo"      : nome_arquivo,
        "caminho_relativo"  : caminho_relativo,
        "derivado_de"       : derivado_de,
        "ferramenta"        : ferramenta or f"pipeline v{VERSAO_PIPELINE}",
        "tamanho_bytes"     : tamanho,
        "hash_sha256"       : sha256,
        "hash_md5"          : md5,
        "integridade_orig"  : int_orig,
        "integridade_backup": int_backup,
        "data_hora"         : agora_iso(),
        "analista"          : ANALISTA,
        "status"            : status,
        "observacoes"       : observacoes,
    }


# ── Salvar artefato derivado gerado pelo pipeline ─────────────────────────────
def salvar_derivado(
    raiz: str, conteudo: str | bytes, nome_arquivo: str,
    subpasta: str, id_artefato: str, etapa: str,
    descricao: str, derivado_de: str, ferramenta: str = "",
) -> dict:
    dir_dest = os.path.join(raiz, subpasta)
    os.makedirs(dir_dest, exist_ok=True)
    caminho = os.path.join(dir_dest, nome_arquivo)
    modo = "wb" if isinstance(conteudo, bytes) else "w"
    enc  = None if isinstance(conteudo, bytes) else "utf-8"
    with open(caminho, modo, encoding=enc) as f:
        f.write(conteudo)
    sha256, md5 = calcular_hashes(caminho)
    return novo_registro(
        id_artefato=id_artefato, etapa=etapa, tipo="derivado",
        descricao=descricao, nome_arquivo=nome_arquivo,
        caminho_relativo=f"{subpasta}/{nome_arquivo}",
        derivado_de=derivado_de, ferramenta=ferramenta,
        tamanho=os.path.getsize(caminho), sha256=sha256, md5=md5,
    )


# ── Leitura do caso.json ──────────────────────────────────────────────────────
def carregar_caso(raiz: str) -> dict:
    p = caso_json_path(raiz)
    if not os.path.isfile(p):
        raise FileNotFoundError(
            f"caso.json não encontrado em '{raiz}'.\n"
            "Execute a Etapa 1 primeiro: python pipeline.py"
        )
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)

def atualizar_etapa(raiz: str, etapa: int):
    p = caso_json_path(raiz)
    if not os.path.isfile(p): return
    with open(p, "r", encoding="utf-8") as f:
        dados = json.load(f)
    dados["etapa_atual"] = etapa
    with open(p, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)

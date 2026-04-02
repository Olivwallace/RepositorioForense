"""
modules/relatorio.py — Laudo pericial em PDF (fpdf2)

Versão expandida:
  - cadeia de custódia
  - entidades extraídas
  - resultados OSINT por categoria
  - resumo do grafo de correlação
  - top nós por centralidade / score OSINT
  - análise de IA interpretável
  - parecer do LLM
  - discussão jurídica e limitações
"""

import json
import os

from core.custodia import (
    ler_registros,
    proximo_id,
    novo_registro,
    calcular_hashes,
    registrar_artefatos,
    agora_display,
)
from config.settings import (
    ANALISTA,
    ORIENTADOR,
    INSTITUICAO,
    NORMA,
    VERSAO_PIPELINE,
)

try:
    from fpdf import FPDF
    FPDF_OK = True
except ImportError:
    FPDF_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# Helpers de renderização
# ══════════════════════════════════════════════════════════════════════════════

AZUL = (30, 56, 100)
CINZA = (90, 90, 90)
VERMELHO = (120, 0, 0)


def _largura_util(pdf):
    return pdf.w - pdf.l_margin - pdf.r_margin


def _sanitizar_pdf(texto: str) -> str:
    return (
        str(texto or "")
        .replace("—", "-")
        .replace("–", "-")
        .replace("“", '"')
        .replace("”", '"')
        .replace("’", "'")
        .replace("‘", "'")
        .replace("✓", "OK")
        .replace("⚠", "ATENCAO")
        .replace("•", "-")
        .replace("…", "...")
        .strip()
    )


def _linha(pdf, texto="", tamanho=10, negrito=False, cor=(0, 0, 0)):
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Arial", "B" if negrito else "", tamanho)
    pdf.set_text_color(*cor)
    pdf.multi_cell(_largura_util(pdf), 6, _sanitizar_pdf(texto))


def _titulo_secao(pdf, numero: str, titulo: str):
    pdf.ln(2)
    _linha(pdf, f"{numero}. {titulo}", 11, True, AZUL)
    pdf.ln(1)


def _texto_curto(valor, limite=110):
    s = str(valor or "")
    return s if len(s) <= limite else s[:limite - 3] + "..."


def _join_lista(lista, limite=5):
    if not lista:
        return "-"
    lista = [str(x) for x in lista]
    if len(lista) <= limite:
        return ", ".join(lista)
    return ", ".join(lista[:limite]) + f" (+{len(lista) - limite})"


def _fmt_pct(v):
    try:
        return f"{float(v):.1%}"
    except Exception:
        return "0.0%"


def _fmt_float(v, casas=4):
    try:
        return f"{float(v):.{casas}f}"
    except Exception:
        return "0.0000"


def _bloco_chave_valor(pdf, chave, valor, tamanho=9):
    largura_total = _largura_util(pdf)
    largura_chave = 40
    largura_valor = largura_total - largura_chave

    pdf.set_x(pdf.l_margin)
    pdf.set_font("Arial", "B", tamanho)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(largura_chave, 6, _sanitizar_pdf(f"{chave}:"))
    pdf.set_font("Arial", "", tamanho)
    pdf.multi_cell(largura_valor, 6, _sanitizar_pdf(valor))
    pdf.ln(1)


def _resumo_categoria_osint(dados: dict, topn: int = 5) -> list[str]:
    linhas = []
    if not isinstance(dados, dict):
        return linhas

    for chave, info in list(dados.items())[:topn]:
        if not isinstance(info, dict):
            continue

        risco = info.get("risco", "-")
        score = info.get("score_osint", 0.0)

        extras = []
        for campo in (
            "vt_malicioso",
            "abuseipdb_score",
            "dominio_recente",
            "otx_pulses",
            "voip",
            "operadora",
            "tipo",
        ):
            if campo in info and info[campo] not in ("", None, [], {}):
                extras.append(f"{campo}={info[campo]}")

        linha = (
            f"{_texto_curto(chave, 70)} | "
            f"risco={str(risco).upper()} | "
            f"score={_fmt_float(score, 3)}"
        )
        if extras:
            linha += " | " + "; ".join(extras[:3])

        linhas.append(linha)

    return linhas


def _top_no_linhas(lista: list[dict], campo: str, topn: int = 5) -> list[str]:
    linhas = []
    for item in (lista or [])[:topn]:
        linhas.append(
            f"{_texto_curto(item.get('id', ''), 55)} | "
            f"tipo={item.get('tipo', '-')} | "
            f"{campo}={item.get(campo, 0)} | "
            f"risco={item.get('risco', '-')}"
        )
    return linhas


# ══════════════════════════════════════════════════════════════════════════════
# Execução pública
# ══════════════════════════════════════════════════════════════════════════════

def executar(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm=None):
    if not FPDF_OK:
        print("  [AVISO] fpdf2 não instalado. Gerando laudo em TXT.")
        _gerar_txt(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm)
        return

    _gerar_pdf(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm)


# ══════════════════════════════════════════════════════════════════════════════
# PDF
# ══════════════════════════════════════════════════════════════════════════════

def _gerar_pdf(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm=None):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_margins(18, 15, 18)
    pdf.add_page()

    # ── Cabeçalho / folha inicial ────────────────────────────────────────────
    _linha(pdf, INSTITUICAO, 11, True, AZUL)
    _linha(pdf, "LAUDO PERICIAL COMPUTACIONAL - TCC-II", 14, True, AZUL)
    _linha(pdf, f"Pipeline Investigativo Forense v{VERSAO_PIPELINE}", 9, False, CINZA)
    pdf.ln(5)

    _bloco_chave_valor(pdf, "Analista", ANALISTA)
    _bloco_chave_valor(pdf, "Orientador", ORIENTADOR)
    _bloco_chave_valor(pdf, "ID do caso", caso.get("id_caso", "-"))
    _bloco_chave_valor(pdf, "Tipo do caso", caso.get("tipo_caso", "-"))
    _bloco_chave_valor(pdf, "Norma", NORMA)
    _bloco_chave_valor(pdf, "Emitido em", agora_display())

    pdf.ln(3)
    _linha(
        pdf,
        "Este laudo apresenta os resultados da execução automatizada do pipeline investigativo "
        "forense, com preservação da cadeia de custódia, extração de entidades, enriquecimento "
        "OSINT, correlação em grafo e análise de IA interpretável.",
        9,
    )

    # ── 1. Cadeia de custódia ────────────────────────────────────────────────
    _titulo_secao(pdf, "1", "CADEIA DE CUSTODIA")

    registros = ler_registros(raiz)
    _linha(pdf, f"Total de registros: {len(registros)}", 9)

    for r in registros[:25]:
        _linha(
            pdf,
            f"{r['id_artefato']} | {r['tipo_artefato']} | {r['etapa_origem']}",
            9,
            True
        )
        if r.get("descricao"):
            _linha(pdf, f"Descricao : {_texto_curto(r['descricao'], 110)}", 8)
        if r.get("derivado_de"):
            _linha(pdf, f"Derivado de: {r['derivado_de']}", 8)
        if r.get("hash_sha256"):
            _linha(pdf, f"SHA-256   : {r['hash_sha256']}", 7)
        _linha(pdf, f"Status    : {r.get('status', '-')} | {r.get('data_hora', '-')}", 8)
        pdf.ln(1)

    if len(registros) > 25:
        _linha(
            pdf,
            f"(Demais registros omitidos no corpo do PDF: +{len(registros)-25})",
            8,
            False,
            CINZA
        )

    # ── 2. Entidades extraídas ───────────────────────────────────────────────
    _titulo_secao(pdf, "2", "ENTIDADES EXTRAIDAS")

    labels = {
        "ips": "IPs",
        "urls": "URLs",
        "dominios": "Dominios",
        "emails": "E-mails",
        "telefones": "Telefones",
        "pix_uuid": "Chaves PIX (UUID)",
        "pix_cpf": "Chaves PIX (CPF)",
        "e2e_ids": "IDs E2E",
        "valores_brl": "Valores monetarios",
        "links_html": "Links HTML",
    }

    for chave, rotulo in labels.items():
        valores = entidades.get(chave, [])
        if valores:
            _linha(pdf, f"{rotulo}: {_join_lista(valores, 6)}", 9)

    if entidades.get("qrcodes"):
        _linha(pdf, f"QR Codes: {_join_lista(entidades['qrcodes'], 4)}", 9)

    # ── 3. Resultados OSINT ──────────────────────────────────────────────────
    _titulo_secao(pdf, "3", "RESULTADOS OSINT")

    categorias_osint = [
        ("ips", "IPs"),
        ("urls", "URLs"),
        ("dominios", "Dominios"),
        ("emails", "E-mails"),
        ("telefones", "Telefones"),
        ("hashes", "Hashes"),
    ]

    for chave, titulo in categorias_osint:
        dados = resultados_osint.get(chave, {})
        if not dados:
            continue

        _linha(pdf, titulo, 10, True)
        linhas = _resumo_categoria_osint(dados, 5)
        for linha in linhas:
            _linha(pdf, f"- {linha}", 8)
        pdf.ln(1)

    # ── 4. Grafo de correlação ───────────────────────────────────────────────
    _titulo_secao(pdf, "4", "GRAFO DE CORRELACAO")

    grafo_json = _carregar_ultimo_json_grafo(raiz)
    if grafo_json:
        metricas = grafo_json.get("metricas", {})

        _bloco_chave_valor(pdf, "Total de nos", metricas.get("total_nos", 0))
        _bloco_chave_valor(pdf, "Total de arestas", metricas.get("total_arestas", 0))
        _bloco_chave_valor(pdf, "Densidade", metricas.get("densidade", 0))
        _bloco_chave_valor(pdf, "Componentes fracos", metricas.get("componentes_fracos", 0))
        _bloco_chave_valor(pdf, "Comunidades", metricas.get("comunidades_total", 0))

        if metricas.get("distribuicao_tipos"):
            _linha(pdf, "Distribuicao por tipo de no:", 9, True)
            for k, v in metricas["distribuicao_tipos"].items():
                _linha(pdf, f"- {k}: {v}", 8)

        if metricas.get("distribuicao_riscos"):
            _linha(pdf, "Distribuicao por risco:", 9, True)
            for k, v in metricas["distribuicao_riscos"].items():
                _linha(pdf, f"- {k}: {v}", 8)

        if metricas.get("top_betweenness"):
            _linha(pdf, "Top nos por betweenness:", 9, True)
            for linha in _top_no_linhas(metricas["top_betweenness"], "betweenness", 5):
                _linha(pdf, f"- {linha}", 8)

        if metricas.get("top_pagerank"):
            _linha(pdf, "Top nos por PageRank:", 9, True)
            for linha in _top_no_linhas(metricas["top_pagerank"], "pagerank", 5):
                _linha(pdf, f"- {linha}", 8)

        if metricas.get("top_score_osint"):
            _linha(pdf, "Top nos por score OSINT:", 9, True)
            for linha in _top_no_linhas(metricas["top_score_osint"], "score_osint", 5):
                _linha(pdf, f"- {linha}", 8)

    caminho_png = _ultimo_png_grafo(raiz)
    if caminho_png and os.path.isfile(caminho_png):
        pdf.ln(2)
        try:
            pdf.set_x(pdf.l_margin)
            pdf.image(caminho_png, x=pdf.l_margin, w=170)
            pdf.ln(2)
        except Exception:
            _linha(
                pdf,
                f"[Aviso] Nao foi possivel embutir a imagem do grafo: {caminho_png}",
                8,
                False,
                CINZA
            )

    # ── 5. IA interpretável ──────────────────────────────────────────────────
    _titulo_secao(pdf, "5", "ANALISE DE IA INTERPRETAVEL")

    su = resultado_ia.get("score_unificado", {})
    bert = resultado_ia.get("bert", {})
    lime = resultado_ia.get("lime", {})
    heur = resultado_ia.get("heuristicas", {})

    _bloco_chave_valor(pdf, "Score final", _fmt_pct(su.get("score_final", 0)))
    _bloco_chave_valor(pdf, "Veredicto", su.get("veredicto", "-"))
    _bloco_chave_valor(pdf, "Formula", su.get("formula", "-"))

    pdf.ln(1)
    _linha(pdf, "Camada textual (modelo zero-shot):", 9, True)
    _linha(
        pdf,
        f"Label={bert.get('label', '-')} | score fraude={_fmt_pct(bert.get('score_fraude', 0))} | "
        f"modelo={bert.get('modelo', '-')}",
        8
    )

    pdf.ln(1)
    _linha(pdf, "Heuristicas deterministicas:", 9, True)
    _linha(
        pdf,
        f"score={_fmt_pct(heur.get('score_heuristico', 0))} | nivel={heur.get('nivel', '-')} | "
        f"gatilhos totais={heur.get('total_gatilhos', 0)}",
        8
    )

    if heur.get("gatilhos"):
        for categoria, achados in heur["gatilhos"].items():
            _linha(pdf, f"- {categoria}: {_join_lista(achados, 6)}", 8)

    pdf.ln(1)
    _linha(pdf, "LIME - tokens mais relevantes:", 9, True)

    tokens_pos = lime.get("tokens_que_indicam_fraude", [])[:8]
    tokens_neg = lime.get("tokens_que_reduzem_risco", [])[:5]

    if tokens_pos:
        _linha(pdf, "Tokens que indicam fraude:", 8, True)
        for token, peso in tokens_pos:
            _linha(pdf, f"- {token} ({peso})", 8)

    if tokens_neg:
        _linha(pdf, "Tokens que reduzem risco:", 8, True)
        for token, peso in tokens_neg:
            _linha(pdf, f"- {token} ({peso})", 8)

    # ── 6. Parecer do LLM ────────────────────────────────────────────────────
    if resultado_llm and resultado_llm.get("resposta_llm"):
        _titulo_secao(pdf, "6", "PARECER DO LLM")

        resposta = resultado_llm.get("resposta_llm", {})

        _bloco_chave_valor(
            pdf,
            "Modelo",
            f"{resultado_llm.get('provider', '-')}/{resultado_llm.get('modelo', '-')}"
        )

        _bloco_chave_valor(
            pdf,
            "Prompt",
            resultado_llm.get("nome_prompt", "-")
        )

        _bloco_chave_valor(
            pdf,
            "Versao",
            resultado_llm.get("versao_prompt", "-")
        )

        _bloco_chave_valor(
            pdf,
            "Veredicto",
            resposta.get("veredicto", "-")
        )

        _bloco_chave_valor(
            pdf,
            "Confianca",
            _fmt_pct(resposta.get("confianca", 0))
        )

        _bloco_chave_valor(
            pdf,
            "Tipo de fraude",
            resposta.get("tipo_fraude", "-")
        )

        pdf.ln(1)

        if resposta.get("resumo_executivo"):
            _linha(pdf, "Resumo executivo:", 9, True)
            _linha(pdf, resposta["resumo_executivo"], 8)
            pdf.ln(1)

        if resposta.get("justificativa_tecnica"):
            _linha(pdf, "Justificativa tecnica:", 9, True)
            for item in resposta["justificativa_tecnica"][:6]:
                _linha(pdf, f"- {item}", 8)
                pdf.ln(1)

        if resposta.get("evidencias_determinantes"):
            _linha(pdf, "Evidencias determinantes:", 9, True)
            for item in resposta["evidencias_determinantes"][:5]:
                _linha(pdf, f"- {item}", 8)
            pdf.ln(1)

        if resposta.get("inconsistencias"):
            _linha(pdf, "Inconsistencias detectadas:", 9, True)
            for inc in resposta["inconsistencias"][:4]:
                _linha(
                    pdf,
                    f"- {inc.get('tipo','-')} | "
                    f"{inc.get('descricao','-')} | "
                    f"severidade={inc.get('severidade','-')}",
                    8
                )
            pdf.ln(1)

        if resposta.get("recomendacoes_periciais"):
            _linha(pdf, "Recomendacoes periciais:", 9, True)
            for rec in resposta["recomendacoes_periciais"][:4]:
                _linha(pdf, f"- {rec}", 8)
            pdf.ln(1)

        if resposta.get("limitacoes"):
            _linha(pdf, "Limitacoes da correlacao contextual:", 9, True)
            for item in resposta["limitacoes"][:4]:
                _linha(pdf, f"- {item}", 8)
            pdf.ln(1)

    # ── 7. Metodologia / limitações ─────────────────────────────────────────
    _titulo_secao(pdf, "7", "METODOLOGIA, LIMITACOES E DISCUSSAO JURIDICA")

    _linha(
        pdf,
        "A cadeia de custodia foi mantida por meio de registros sequenciais, calculo de hashes "
        "SHA-256 e MD5 e rastreabilidade entre artefatos primarios e derivados. "
        "A etapa OSINT utilizou fontes abertas e servicos externos de reputacao/enriquecimento, "
        "com cache local para evitar reconsultas desnecessarias.",
        9
    )

    _linha(
        pdf,
        "A camada de IA e auxiliar ao perito, nao substituindo o juizo tecnico humano. "
        "A classificacao textual foi complementada por heuristicas deterministicas e por "
        "explicabilidade local via LIME, permitindo contestabilidade e auditabilidade.",
        9
    )

    _linha(
        pdf,
        "Limitacoes: resultados de OSINT dependem da disponibilidade das APIs e da atualidade das bases "
        "consultadas; o grafo desta versao opera principalmente com entidades agregadas por caso; "
        "cenarios sinteticos ou parcialmente sinteticos devem ser explicitados na apresentacao dos resultados.",
        9
    )

    _linha(
        pdf,
        "Base normativa e juridica: ABNT-ISO 27037:2013; CPP arts. 158-A a 158-F; "
        "LGPD art. 7º, especialmente no contexto de investigacao e tratamento minimizado de dados.",
        9
    )

    pdf.ln(2)
    _linha(
        pdf,
        "DECLARACAO: Os resultados de IA e OSINT constituem instrumentos auxiliares. "
        "O veredicto final permanece sob responsabilidade do perito signatario.",
        9,
        False,
        VERMELHO
    )

    # ── Salva PDF ────────────────────────────────────────────────────────────
    os.makedirs(os.path.join(raiz, "etapa6_relatorio"), exist_ok=True)
    id_pdf, _ = proximo_id(raiz)
    nome_pdf = f"{id_pdf}_laudo_pericial.pdf"
    caminho_pdf = os.path.join(raiz, "etapa6_relatorio", nome_pdf)
    pdf.output(caminho_pdf)

    sha256, md5 = calcular_hashes(caminho_pdf)

    ids_base = ", ".join(
        a.get("id_artefato", "")
        for a in caso.get("artefatos_primarios", [])
        if a.get("id_artefato")
    )

    reg = novo_registro(
        id_artefato=id_pdf,
        etapa="Etapa 6 - Laudo",
        tipo="derivado",
        descricao="Laudo Pericial PDF",
        nome_arquivo=nome_pdf,
        caminho_relativo=f"etapa6_relatorio/{nome_pdf}",
        derivado_de=ids_base,
        tamanho=os.path.getsize(caminho_pdf),
        sha256=sha256,
        md5=md5,
        status="OK",
    )
    registrar_artefatos(raiz, [reg])

    print(f"  Laudo PDF gerado: {caminho_pdf}")


# ══════════════════════════════════════════════════════════════════════════════
# TXT fallback
# ══════════════════════════════════════════════════════════════════════════════

def _gerar_txt(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm=None):
    su = resultado_ia.get("score_unificado", {})

    linhas = [
        "=" * 70,
        "LAUDO PERICIAL COMPUTACIONAL",
        "=" * 70,
        f"Caso       : {caso.get('id_caso', '-')}",
        f"Tipo       : {caso.get('tipo_caso', '-')}",
        f"Emitido em : {agora_display()}",
        "",
        f"Score final: {_fmt_pct(su.get('score_final', 0))}",
        f"Veredicto  : {su.get('veredicto', '-')}",
        f"Formula    : {su.get('formula', '-')}",
        "",
        "Entidades:",
        f"IPs        : {_join_lista(entidades.get('ips', []), 6)}",
        f"URLs       : {_join_lista(entidades.get('urls', []), 6)}",
        f"Dominios   : {_join_lista(entidades.get('dominios', []), 6)}",
        f"E-mails    : {_join_lista(entidades.get('emails', []), 6)}",
        f"Telefones  : {_join_lista(entidades.get('telefones', []), 6)}",
        "",
        "Categorias OSINT:",
        f"IPs        : {len(resultados_osint.get('ips', {}))}",
        f"URLs       : {len(resultados_osint.get('urls', {}))}",
        f"Dominios   : {len(resultados_osint.get('dominios', {}))}",
        f"E-mails    : {len(resultados_osint.get('emails', {}))}",
        f"Telefones  : {len(resultados_osint.get('telefones', {}))}",
        f"Hashes     : {len(resultados_osint.get('hashes', {}))}",
        "=" * 70,
    ]

    if resultado_llm and resultado_llm.get("resposta_llm"):
        resposta = resultado_llm.get("resposta_llm", {})

        linhas.extend([
            "",
            "CORRELACAO LLM:",
            f"Veredicto : {resposta.get('veredicto', '-')}",
            f"Confianca : {_fmt_pct(resposta.get('confianca', 0))}",
            f"Tipo      : {resposta.get('tipo_fraude', '-')}",
        ])

        if resposta.get("resumo_executivo"):
            linhas.extend([
                "",
                "Resumo executivo:",
                resposta.get("resumo_executivo", "-"),
            ])

    os.makedirs(os.path.join(raiz, "etapa6_relatorio"), exist_ok=True)
    id_txt, _ = proximo_id(raiz)
    nome_txt = f"{id_txt}_laudo.txt"
    caminho_txt = os.path.join(raiz, "etapa6_relatorio", nome_txt)

    with open(caminho_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas))

    print(f"  Laudo TXT gerado: {caminho_txt}")


# ══════════════════════════════════════════════════════════════════════════════
# Helpers de leitura de artefatos da etapa 4
# ══════════════════════════════════════════════════════════════════════════════

def _carregar_ultimo_json_grafo(raiz: str) -> dict:
    pasta = os.path.join(raiz, "etapa4_correlacao")
    if not os.path.isdir(pasta):
        return {}

    candidatos = [
        os.path.join(pasta, f)
        for f in os.listdir(pasta)
        if f.lower().endswith("_grafo.json")
    ]
    if not candidatos:
        return {}

    candidatos.sort(key=os.path.getmtime, reverse=True)
    try:
        with open(candidatos[0], "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _ultimo_png_grafo(raiz: str) -> str:
    pasta = os.path.join(raiz, "etapa4_correlacao")
    if not os.path.isdir(pasta):
        return ""

    candidatos = [
        os.path.join(pasta, f)
        for f in os.listdir(pasta)
        if f.lower().endswith("_grafo.png")
    ]
    if not candidatos:
        return ""

    candidatos.sort(key=os.path.getmtime, reverse=True)
    return candidatos[0]


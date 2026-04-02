"""
modules/correlacao_llm.py — Correlação contextual e semântica via LLM
Pipeline Investigativo Forense v3.0

Esta camada recebe TODOS os resultados do pipeline e usa o LLM para:
  1. Detectar inconsistências entre artefatos que outros modelos não capturam
     Ex: boleto diz "Banco Inter" mas infraestrutura é de outro provedor
  2. Correlacionar entidades semanticamente
     Ex: nome de empresa no e-mail ≠ nome no WHOIS do domínio
  3. Identificar o padrão de fraude pelo conjunto, não por artefato isolado
  4. Gerar justificativa pericial em linguagem formal para o laudo

Fluxo:
  anonimizar_para_llm() → montar_dossie() → renderizar_prompt()
  → LLMClient.gerar() → parsear_resposta() → registrar_na_custodia()

Auditabilidade:
  - Hash do prompt renderizado registrado na cadeia de custódia
  - Hash do arquivo prompts.json registrado (detecta edições)
  - Resposta completa salva como artefato derivado com SHA-256
  - Campo 'cadeia_de_raciocinio' garante Chain-of-Thought auditável
"""

import json
import os
from typing import Any

from core.llm_client import get_llm_client, get_prompt_manager, ResultadoLLM
from core.anonymizer import anonimizar_texto_para_llm, PoliticaAnonimizacao
from core.custodia import (
    proximo_id, salvar_derivado, registrar_artefatos,
    agora_iso, carregar_caso,
)
from config.settings import VERSAO_PIPELINE


# ══════════════════════════════════════════════════════════════════════════════
# Montagem do dossiê
# ══════════════════════════════════════════════════════════════════════════════

def _resumo_artefatos(caso: dict) -> str:
    """Resume os artefatos primários para o prompt."""
    linhas = []
    for arf in caso.get("artefatos_primarios", []):
        linhas.append(
            f"  - {arf['id_artefato']} | {arf.get('tipo','?')} | "
            f"SHA-256: {arf.get('hash_sha256','')[:16]}..."
        )
    return "\n".join(linhas) if linhas else "Nenhum artefato registrado"


def _resumo_entidades(entidades: dict) -> str:
    """Serializa entidades relevantes de forma compacta para o prompt."""
    relevantes = {
        "ips"       : entidades.get("ips", [])[:5],
        "urls"      : entidades.get("urls", [])[:5],
        "emails"    : entidades.get("emails", [])[:5],
        "telefones" : entidades.get("telefones", [])[:5],
        "pix_uuid"  : entidades.get("pix_uuid", [])[:3],
        "pix_cpf"   : entidades.get("pix_cpf", [])[:3],
        "valores_brl": entidades.get("valores_brl", [])[:5],
        "e2e_ids"   : entidades.get("e2e_ids", [])[:3],
        "links_html": entidades.get("links_html", [])[:5],
    }
    # Remove listas vazias
    relevantes = {k: v for k, v in relevantes.items() if v}
    return json.dumps(relevantes, ensure_ascii=False, indent=2)


def _resumo_osint(resultados_osint: dict) -> str:
    """Resume OSINT por entidade de forma compacta."""
    partes = []
    for categoria, dados in resultados_osint.items():
        if not isinstance(dados, dict) or not dados:
            continue
        partes.append(f"\n{categoria.upper()}:")
        for entidade, info in list(dados.items())[:5]:
            if not isinstance(info, dict):
                continue
            risco = info.get("risco", "")
            pais  = info.get("pais", "")
            isp   = info.get("isp", "")
            idade = info.get("dominio_idade_dias")
            vt    = info.get("vt_malicioso", 0)
            ab    = info.get("abuseipdb_score", 0)
            voip  = info.get("voip", False)
            reg   = info.get("whois_registrante", "")

            linha = f"  • {entidade[:60]}"
            if risco:  linha += f" | risco: {risco.upper()}"
            if pais:   linha += f" | {pais}"
            if isp:    linha += f" | {isp}"
            if idade is not None: linha += f" | domínio: {idade} dias"
            if vt:     linha += f" | VT malicioso: {vt}"
            if ab:     linha += f" | AbuseIPDB: {ab}"
            if voip:   linha += " | ⚠ VoIP"
            if reg:    linha += f" | registrante: {reg}"
            partes.append(linha)

    return "\n".join(partes) if partes else "Sem resultados OSINT"


def _resumo_grafo(grafo: dict) -> str:
    """Resume métricas do grafo para o prompt."""
    if not grafo:
        return "Grafo não disponível"

    metricas = grafo.get("metricas", {})
    nos_criticos = [
        n for n in grafo.get("nos", [])
        if n.get("risco") in ("crítico", "alto")
    ]
    mais_conectados = metricas.get("nos_mais_conectados", [])

    linhas = [
        f"Nós: {metricas.get('total_nos',0)} | Arestas: {metricas.get('total_arestas',0)}",
    ]
    if nos_criticos:
        linhas.append(f"Nós de risco crítico/alto: {', '.join(n['id'] for n in nos_criticos[:5])}")
    if mais_conectados:
        linhas.append(f"Mais conectados: {', '.join(f'{n[0]}({n[1]})' for n in mais_conectados[:3])}")

    return "\n".join(linhas)


def _resumo_bert(resultado_ia: dict) -> tuple[str, str, str]:
    """Extrai label, score e tokens LIME do resultado IA."""
    bert = resultado_ia.get("bert", {})
    lime = resultado_ia.get("lime", {})

    label  = bert.get("label", "N/A")
    score  = f"{bert.get('score_fraude', 0):.1%}"
    tokens = ", ".join(
        f'"{t}"({p:+.2f})'
        for t, p in lime.get("tokens_que_indicam_fraude", [])[:5]
    ) or "N/A"

    return label, score, tokens


def _resumo_heuristicas(resultado_ia: dict) -> str:
    """Serializa heurísticas de engenharia social para o prompt."""
    heur = resultado_ia.get("heuristicas", {})
    if not heur:
        return "N/A"
    return json.dumps({
        "score" : heur.get("score_heuristico", 0),
        "nivel" : heur.get("nivel", ""),
        "gatilhos": heur.get("gatilhos", {}),
    }, ensure_ascii=False)


# ══════════════════════════════════════════════════════════════════════════════
# Anonimização antes de enviar ao LLM
# ══════════════════════════════════════════════════════════════════════════════

def _anonimizar_dossie(variaveis: dict) -> tuple[dict, dict]:
    """
    Anonimiza os campos textuais do dossiê antes de enviar ao LLM.
    Retorna (variaveis_anonimizadas, mapa_tokens_global).

    Política: anonimiza dados da VÍTIMA, preserva dados do SUSPEITO
    (IPs, domínios, chaves PIX do golpista são evidência investigativa).
    """
    politica = PoliticaAnonimizacao(
        cpf=True, cnpj=True, email=True,
        telefone=True, nomes=True,
        ip=False,    # IPs são evidência — preservar
        url=False,   # URLs são evidência — preservar
    )

    mapa_global: dict = {}
    vars_anon = {}

    campos_para_anonimizar = ["artefatos_resumo", "heuristicas_json"]

    for chave, valor in variaveis.items():
        if chave in campos_para_anonimizar and isinstance(valor, str):
            resultado = anonimizar_texto_para_llm(valor, politica)
            vars_anon[chave] = resultado.texto_anonimizado
            mapa_global.update(resultado.mapa_tokens)
        else:
            vars_anon[chave] = valor

    return vars_anon, mapa_global


# ══════════════════════════════════════════════════════════════════════════════
# Função principal
# ══════════════════════════════════════════════════════════════════════════════

def executar(
    raiz        : str,
    entidades   : dict,
    resultados_osint: dict,
    grafo       : dict,
    resultado_ia: dict,
    nome_prompt : str = "correlacao_contextual",
) -> dict:
    """
    Ponto de entrada da correlação LLM.

    Args:
        raiz            : pasta raiz do caso
        entidades       : saída da Etapa 2
        resultados_osint: saída da Etapa 3
        grafo           : saída da Etapa 4
        resultado_ia    : saída da Etapa 5 (BERT + LIME + heurísticas)
        nome_prompt     : qual prompt usar (deve existir em prompts.json)

    Returns:
        dict com veredicto, inconsistências, correlações e metadados de custódia
    """
    caso      = carregar_caso(raiz)
    ids_base  = ", ".join(entidades.get("_ids_base", []))
    mgr       = get_prompt_manager()
    cliente   = get_llm_client()

    print(f"  [LLM] Provider: {cliente.provider} | Modelo: {cliente.model}")
    print(f"  [LLM] Prompt  : '{nome_prompt}' v{mgr._prompts.get(nome_prompt,{}).get('versao','?')}")
    print(f"  [LLM] Hash arquivo prompts: {mgr.hash_arquivo()[:16]}...")

    # ── 1. Monta variáveis do dossiê ──────────────────────────────────────────
    bert_label, bert_score, lime_tokens = _resumo_bert(resultado_ia)

    variaveis_raw = {
        "tipo_caso"       : caso.get("tipo_caso", ""),
        "artefatos_resumo": _resumo_artefatos(caso),
        "entidades_json"  : _resumo_entidades(entidades),
        "osint_json"      : _resumo_osint(resultados_osint),
        "bert_label"      : bert_label,
        "bert_score"      : bert_score,
        "lime_tokens"     : lime_tokens,
        "heuristicas_json": _resumo_heuristicas(resultado_ia),
        "grafo_resumo"    : _resumo_grafo(grafo),
        "score_bert"      : resultado_ia.get("score_unificado", {}).get("score_final", 0),
        "score_osint"     : resultado_ia.get("score_osint", 0),
        "score_heuristicas": resultado_ia.get("heuristicas", {}).get("score_heuristico", 0),
    }

    # ── 2. Anonimiza dados da vítima antes de enviar ao LLM ──────────────────
    print("  [LLM] Anonimizando dossiê para envio...")
    variaveis_anon, mapa_anon = _anonimizar_dossie(variaveis_raw)
    print(f"        {len(mapa_anon)} tokens anonimizados")

    # ── 3. Renderiza prompt (substitui variáveis no template) ─────────────────
    try:
        prompt, versao_prompt, prompt_hash = mgr.renderizar(nome_prompt, variaveis_anon)
    except KeyError as e:
        print(f"  [LLM] Prompt não encontrado: {e}")
        return {"status": "prompt_nao_encontrado", "erro": str(e)}

    print(f"  [LLM] Prompt hash: {prompt_hash[:16]}... ({len(prompt)} chars)")

    # Salva o prompt renderizado para auditoria pré-envio
    id_prompt, _ = proximo_id(raiz)
    reg_prompt = salvar_derivado(
        raiz         = raiz,
        conteudo     = prompt,
        nome_arquivo = f"{id_prompt}_llm_prompt_renderizado.txt",
        subpasta     = "etapa5_ia",
        id_artefato  = id_prompt,
        etapa        = "Etapa 5b — Correlação LLM",
        descricao    = f"Prompt renderizado do LLM antes do envio ({nome_prompt} v{versao_prompt})",
        derivado_de  = ids_base,
        ferramenta   = f"modules/correlacao_llm.py v{VERSAO_PIPELINE} | prompt_hash:{prompt_hash[:12]}",
    )
    registrar_artefatos(raiz, [reg_prompt])

    if not _confirmar_envio_prompt(prompt, prompt_hash):
        print("  [LLM] Envio cancelado pelo usuário após validação do prompt.")
        return {
            "status"     : "cancelado_usuario",
            "prompt_hash": prompt_hash,
            "provider"   : cliente.provider,
            "modelo"     : cliente.model,
            "nome_prompt": nome_prompt,
            "versao_prompt": versao_prompt,
        }

    # ── 4. Chama o LLM ────────────────────────────────────────────────────────
    print("  [LLM] Enviando para o modelo...")
    resultado_llm: ResultadoLLM = cliente.gerar(prompt)

    if not resultado_llm.sucesso:
        print(f"  [LLM] Erro: {resultado_llm.erro}")
        return {
            "status"     : "erro_llm",
            "erro"       : resultado_llm.erro,
            "prompt_hash": prompt_hash,
            "provider"   : cliente.provider,
        }

    # ── 5. Parseia resposta JSON ──────────────────────────────────────────────
    resposta_dict = resultado_llm.extrair_json()
    veredicto     = resposta_dict.get("veredicto", "INCONCLUSIVO")
    confianca     = resposta_dict.get("confianca", 0.0)
    inconsistencias = resposta_dict.get("inconsistencias", [])

    print(f"  [LLM] Veredicto    : {veredicto}")
    print(f"  [LLM] Confiança    : {confianca:.0%}")
    print(f"  [LLM] Inconsistências: {len(inconsistencias)}")

    # ── 6. Monta resultado final com metadados de auditabilidade ──────────────
    resultado_final = {
        "gerado_em"        : agora_iso(),
        "provider"         : cliente.provider,
        "modelo"           : cliente.model,
        "nome_prompt"      : nome_prompt,
        "versao_prompt"    : versao_prompt,
        "prompt_hash"      : prompt_hash,
        "arquivo_prompts_hash": mgr.hash_arquivo(),
        "tokens_anonimizados": len(mapa_anon),
        "politica_anonimizacao": "vitima: CPF/CNPJ/email/telefone/nomes | suspeito: preservado",
        "resposta_llm"     : resposta_dict,
        "metadados_custodia": resultado_llm.para_registro_custodia(),
        "referencias_xai"  : [
            "Wei et al. (2022) — Chain-of-Thought Prompting. NeurIPS.",
            "Wang et al. (2023) — Self-Consistency. ICLR.",
            "Mill (2023) — XAI for fraud detection.",
            "Ribeiro et al. (2016) — LIME. KDD.",
        ],
    }

    # ── 7. Salva resposta bruta do LLM como artefato derivado ─────────────────
    # A resposta bruta é salva separadamente do JSON parseado
    # para garantir que nenhum dado seja perdido no parsing
    id_bruto, _ = proximo_id(raiz)
    reg_bruto = salvar_derivado(
        raiz         = raiz,
        conteudo     = resultado_llm.texto_bruto,
        nome_arquivo = f"{id_bruto}_llm_resposta_bruta.txt",
        subpasta     = "etapa5_ia",
        id_artefato  = id_bruto,
        etapa        = "Etapa 5b — Correlação LLM",
        descricao    = f"Resposta bruta do LLM ({cliente.provider}/{cliente.model})",
        derivado_de  = ids_base,
        ferramenta   = f"modules/correlacao_llm.py v{VERSAO_PIPELINE} | prompt:{nome_prompt} v{versao_prompt}",
    )
    registrar_artefatos(raiz, [reg_bruto])

    # ── 8. Salva resultado parseado + metadados ───────────────────────────────
    id_result, _ = proximo_id(raiz)
    reg_result = salvar_derivado(
        raiz         = raiz,
        conteudo     = json.dumps(resultado_final, ensure_ascii=False, indent=2, default=str),
        nome_arquivo = f"{id_result}_llm_correlacao.json",
        subpasta     = "etapa5_ia",
        id_artefato  = id_result,
        etapa        = "Etapa 5b — Correlação LLM",
        descricao    = f"Correlação contextual LLM — veredicto: {veredicto}",
        derivado_de  = ids_base,
        ferramenta   = (
            f"modules/correlacao_llm.py v{VERSAO_PIPELINE} | "
            f"prompt:{nome_prompt} v{versao_prompt} | "
            f"prompt_hash:{prompt_hash[:12]}"
        ),
    )
    registrar_artefatos(raiz, [reg_result])

    # ── 9. Salva mapa de anonimização usado no envio ──────────────────────────
    if mapa_anon:
        id_mapa, _ = proximo_id(raiz)
        reg_mapa = salvar_derivado(
            raiz         = raiz,
            conteudo     = json.dumps({
                "prompt_hash": prompt_hash,
                "mapa"       : mapa_anon,
            }, ensure_ascii=False, indent=2),
            nome_arquivo = f"{id_mapa}_llm_mapa_anonimizacao.json",
            subpasta     = "etapa5_ia",
            id_artefato  = id_mapa,
            etapa        = "Etapa 5b — Correlação LLM",
            descricao    = "Mapa de anonimização do dossiê enviado ao LLM",
            derivado_de  = ids_base,
            ferramenta   = f"core/anonymizer.py v{VERSAO_PIPELINE}",
        )
        registrar_artefatos(raiz, [reg_mapa])

    return resultado_final


# ══════════════════════════════════════════════════════════════════════════════
# Helpers para uso no pipeline.py e no relatório
# ══════════════════════════════════════════════════════════════════════════════

def _confirmar_envio_prompt(prompt: str, prompt_hash: str) -> bool:
    print("\n" + "═" * 70)
    print("  PROMPT FINAL A SER ENVIADO AO LLM")
    print("═" * 70)
    print(f"Hash do prompt: {prompt_hash}")
    print(f"Tamanho      : {len(prompt)} caracteres")
    print("─" * 70)
    print(prompt)
    print("─" * 70)

    while True:
        resp = input("\n  Confirmar envio ao LLM? [s/n]: ").strip().lower()
        if resp in ("s", "sim"):
            return True
        if resp in ("n", "nao", "não"):
            return False
        print("  Resposta inválida. Digite 's' ou 'n'.")

def extrair_veredicto(resultado: dict) -> tuple[str, float]:
    """Extrai (veredicto, confiança) do resultado da correlação LLM."""
    resposta = resultado.get("resposta_llm", {})
    return (
        resposta.get("veredicto", "INCONCLUSIVO"),
        float(resposta.get("confianca", 0.0)),
    )

def extrair_inconsistencias(resultado: dict) -> list[dict]:
    """Extrai lista de inconsistências detectadas pelo LLM."""
    return resultado.get("resposta_llm", {}).get("inconsistencias", [])

def extrair_resumo_executivo(resultado: dict) -> str:
    """Extrai resumo executivo gerado pelo LLM para o laudo."""
    return resultado.get("resposta_llm", {}).get("resumo_executivo", "")

def extrair_cadeia_raciocinio(resultado: dict) -> list[str]:
    """Extrai a cadeia de raciocínio (Chain-of-Thought) do LLM."""
    return resultado.get("resposta_llm", {}).get("cadeia_de_raciocinio", [])

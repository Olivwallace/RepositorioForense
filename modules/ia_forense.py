"""
modules/ia_forense.py — Etapa 5: IA Interpretável

Camada 1 — BERT PT (zero-shot-classification)
  Modelo: neuralmind/bert-base-portuguese-cased
  Tarefa: classifica texto como phishing / fraude financeira /
          engenharia social / legítimo
  Sem fine-tuning, sem treino próprio.
  Referência: Devlin et al. (2019) NAACL — BERT

Camada 2 — LIME (interpretabilidade token-a-token)
  Perturba o texto e mede impacto no score por token.
  Produz lista [(token, peso)] incorporável ao laudo.
  Referência: Ribeiro et al. (2016) KDD — "Why Should I Trust You?"

Camada 3 — Heurísticas (determinístico, sempre disponível)
  Detecta gatilhos de urgência, autoridade e ameaça via listas curadas.
  Serve como validação independente das camadas probabilísticas.

Score unificado:
  BERT × 0.45 + OSINT × 0.40 + Heurísticas × 0.15
  (Isolation Forest removido — substituído por peso maior no OSINT)
"""

import json
import os

from config.settings import (
    BERT_MODEL, BERT_MAX_LEN, LABELS_IA,
    LIME_N_FEATURES, LIME_N_SAMPLES,
    PESO_BERT, PESO_OSINT, PESO_HEURISTICAS,
    GATILHOS_URGENCIA, GATILHOS_AUTORIDADE, GATILHOS_AMEACA,
    VERSAO_PIPELINE,
)
from core.custodia import (
    proximo_id,
    salvar_derivado,
    registrar_artefatos,
    agora_iso,
)

# ── Importações opcionais ─────────────────────────────────────────────────────
_clf = None


def _get_clf():
    """Carrega BERT PT uma única vez (lazy loading ~250MB)."""
    global _clf
    if _clf is not None:
        return _clf
    try:
        from transformers import pipeline as hf_pipeline
        print("  Carregando BERT português (primeira execução: ~250MB)...")
        _clf = hf_pipeline(
            "zero-shot-classification",
            model=BERT_MODEL,
            device=-1,   # CPU — sem GPU necessária
        )
        print("  BERT carregado.")
    except Exception as e:
        print(f"  [AVISO] BERT indisponível: {e}")
        _clf = None
    return _clf


try:
    from lime.lime_text import LimeTextExplainer
    LIME_OK = True
except ImportError:
    LIME_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS DE PREPARAÇÃO DO TEXTO PARA IA
# ══════════════════════════════════════════════════════════════════════════════

def _texto_para_ia(caminho: str) -> str:
    """
    Retorna o texto efetivamente enviado ao BERT/LIME.

    Regras:
      - .eml  -> somente o corpo visível do e-mail
      - .txt/.log -> conteúdo textual direto
      - demais formatos -> ignorados nesta etapa
    """
    ext = os.path.splitext(caminho)[1].lower()

    if ext == ".eml":
        try:
            from parsers.parser_eml import parse as parse_eml
            resultado = parse_eml(caminho)
            corpo = resultado.get("extras", {}).get("corpo", "") or ""
            return corpo.strip()
        except Exception:
            return ""

    if ext in (".txt", ".log"):
        try:
            with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
                return f.read().strip()
        except Exception:
            return ""

    return ""


# ══════════════════════════════════════════════════════════════════════════════
# CAMADA 1 — BERT zero-shot
# ══════════════════════════════════════════════════════════════════════════════

def _texto_para_modelo(texto: str) -> str:
    """
    Retorna exatamente o recorte textual que será enviado ao BERT e ao LIME.
    Mantém consistência entre classificação e explicação.
    """
    texto = (texto or "").strip()
    texto = " ".join(texto.split())
    return texto[:BERT_MAX_LEN]

def classificar_texto(texto: str) -> dict:
    """
    Classifica o texto usando BERT PT em modo zero-shot.
    Labels descritivos ('phishing', 'fraude financeira' etc.) permitem
    usar o conhecimento pré-treinado sem fine-tuning específico.
    """
    clf = _get_clf()

    if clf is None:
        return {
            "label": "INDETERMINADO",
            "score": 0.0,
            "scores": {},
            "status": "BERT não disponível — instale: pip install transformers torch",
        }

    if len(texto.strip()) < 20:
        return {
            "label": "TEXTO_CURTO",
            "score": 0.0,
            "scores": {},
            "status": "texto muito curto",
        }

    try:
        texto_modelo = _texto_para_modelo(texto)
        resultado = clf(texto_modelo, candidate_labels=LABELS_IA)
        label = resultado["labels"][0]
        score = round(resultado["scores"][0], 4)
        scores = dict(zip(resultado["labels"], [round(s, 4) for s in resultado["scores"]]))

        # Score de fraude: soma dos labels não-legítimos
        score_fraude = sum(v for k, v in scores.items() if k != "legítimo")

        return {
            "label": label,
            "score": score,
            "score_fraude": round(min(score_fraude, 1.0), 4),
            "scores": scores,
            "modelo": BERT_MODEL,
            "status": "OK",
        }
    except Exception as e:
        return {
            "label": "ERRO",
            "score": 0.0,
            "scores": {},
            "status": str(e),
        }


# ══════════════════════════════════════════════════════════════════════════════
# CAMADA 2 — LIME (interpretabilidade token-a-token)
# ══════════════════════════════════════════════════════════════════════════════

def explicar_com_lime(texto: str) -> dict:
    """
    Gera explicação LIME para a classificação do BERT.

    Importante:
    - O LIME explica exatamente o mesmo trecho enviado ao BERT
    - As predições são feitas em batch para reduzir tempo
    """
    if not LIME_OK:
        return {
            "tokens_relevantes": [],
            "status": "LIME não instalado — pip install lime",
        }

    clf = _get_clf()
    if clf is None:
        return {"tokens_relevantes": [], "status": "BERT indisponível"}

    texto_modelo = _texto_para_modelo(texto)

    if len(texto_modelo.strip()) < 20:
        return {"tokens_relevantes": [], "status": "texto muito curto"}

    try:
        explainer = LimeTextExplainer(class_names=LABELS_IA)

        def predict_fn(textos: list[str]) -> list[list[float]]:
            """
            Retorna matriz [n_amostras × n_classes] para o LIME.
            Usa batch em vez de loop individual.
            """
            textos_proc = [_texto_para_modelo(t) for t in textos]

            resultados = clf(
                textos_proc,
                candidate_labels=LABELS_IA,
                batch_size=8,
            )

            # quando entra lista, o pipeline retorna lista de dicts
            if isinstance(resultados, dict):
                resultados = [resultados]

            matriz = []
            for r in resultados:
                score_map = dict(zip(r["labels"], r["scores"]))
                matriz.append([score_map.get(l, 0.0) for l in LABELS_IA])

            return matriz

        exp = explainer.explain_instance(
            texto_modelo,
            predict_fn,
            num_features=LIME_N_FEATURES,
            num_samples=LIME_N_SAMPLES,
            top_labels=1,
        )

        label_idx = exp.available_labels()[0]
        tokens = exp.as_list(label=label_idx)
        tokens_pos = [(t, round(p, 4)) for t, p in tokens if p > 0]
        tokens_neg = [(t, round(p, 4)) for t, p in tokens if p < 0]

        return {
            "texto_explicado": texto_modelo,
            "tokens_relevantes": tokens,
            "tokens_que_indicam_fraude": tokens_pos,
            "tokens_que_reduzem_risco": tokens_neg,
            "label_explicada": LABELS_IA[label_idx],
            "status": "OK",
            "referencia": "Ribeiro et al. (2016) KDD — LIME",
        }

    except Exception as e:
        return {"tokens_relevantes": [], "status": f"Erro LIME: {e}"}

# ══════════════════════════════════════════════════════════════════════════════
# CAMADA 3 — Heurísticas de engenharia social
# ══════════════════════════════════════════════════════════════════════════════

def analisar_heuristicas(texto: str) -> dict:
    """
    Detecta gatilhos psicológicos de engenharia social.
    Completamente determinístico e auditável — sem dependência de modelo.
    Serve como validação independente do BERT.
    """
    txt = texto.lower()
    achados: dict = {}
    score = 0.0

    categorias = {
        "urgencia": (GATILHOS_URGENCIA, 0.15),
        "autoridade": (GATILHOS_AUTORIDADE, 0.20),
        "ameaca": (GATILHOS_AMEACA, 0.25),
    }

    for cat, (gatilhos, peso) in categorias.items():
        encontrados = [g for g in gatilhos if g in txt]
        if encontrados:
            achados[cat] = encontrados
            score = min(score + peso * len(encontrados), 1.0)

    return {
        "score_heuristico": round(score, 3),
        "nivel": "alto" if score >= 0.6 else "médio" if score >= 0.3 else "baixo",
        "gatilhos": achados,
        "total_gatilhos": sum(len(v) for v in achados.values()),
    }


# ══════════════════════════════════════════════════════════════════════════════
# SCORE UNIFICADO
# ══════════════════════════════════════════════════════════════════════════════

def score_unificado(
    score_bert: float,
    score_osint: float,
    score_heuristicas: float,
) -> dict:
    """
    Combina as três camadas com pesos documentados.
    Cada peso é auditável e justificado academicamente.
    """
    score = (
        PESO_BERT * score_bert +
        PESO_OSINT * score_osint +
        PESO_HEURISTICAS * score_heuristicas
    )
    score = round(min(score, 1.0), 4)

    if score >= 0.75:
        veredicto = "FORTE INDÍCIO DE FRAUDE"
    elif score >= 0.50:
        veredicto = "INDÍCIO DE FRAUDE"
    elif score >= 0.25:
        veredicto = "SUSPEITO — ANÁLISE ADICIONAL RECOMENDADA"
    else:
        veredicto = "BAIXO RISCO"

    return {
        "score_final": score,
        "veredicto": veredicto,
        "formula": (
            f"BERT({score_bert:.3f})×{PESO_BERT} + "
            f"OSINT({score_osint:.3f})×{PESO_OSINT} + "
            f"Heur({score_heuristicas:.3f})×{PESO_HEURISTICAS} = {score:.3f}"
        ),
        "pesos": {
            "bert": PESO_BERT,
            "osint": PESO_OSINT,
            "heuristicas": PESO_HEURISTICAS,
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
# ETAPA 5 PÚBLICA
# ══════════════════════════════════════════════════════════════════════════════

def executar(raiz: str, entidades: dict, resultados_osint: dict) -> dict:
    """Ponto de entrada da Etapa 5."""
    ids_base = ", ".join(entidades.get("_ids_base", []))

    from core.custodia import carregar_caso
    caso = carregar_caso(raiz)

    textos = []
    for arf in caso.get("artefatos_primarios", []):
        ct = arf.get("caminho_trabalho", "")
        if not ct or not os.path.isfile(ct):
            continue

        texto_ia = _texto_para_ia(ct)
        if texto_ia:
            textos.append(texto_ia[:2000])

    texto_combinado = "\n---\n".join(textos)[:4000].strip()
    texto_modelo = _texto_para_modelo(texto_combinado)

    # Salva o texto efetivamente enviado ao BERT/LIME
    id_txt, _ = proximo_id(raiz)
    reg_txt = salvar_derivado(
        raiz=raiz,
        conteudo=texto_modelo,
        nome_arquivo=f"{id_txt}_bert_texto_entrada.txt",
        subpasta="etapa5_ia",
        id_artefato=id_txt,
        etapa="Etapa 5 — IA Interpretável",
        descricao="Texto efetivamente enviado ao BERT/LIME (após recorte do modelo)",
        derivado_de=ids_base,
        ferramenta=f"modules/ia_forense.py v{VERSAO_PIPELINE}",
    )
    registrar_artefatos(raiz, [reg_txt])

    print("\n" + "═" * 70)
    print("  TEXTO ENVIADO AO BERT/LIME")
    print("═" * 70)
    print(texto_modelo if texto_modelo else "[vazio]")
    print("═" * 70)

    # Camada 1 — BERT
    print("  [IA 1/3] BERT português (zero-shot)...")
    res_bert = classificar_texto(texto_modelo)
    score_bert = res_bert.get("score_fraude", 0.0)
    print(f"    Label: {res_bert.get('label', '?')} | Score fraude: {score_bert:.1%}")

    # Camada 2 — LIME
    print("  [IA 2/3] LIME (explicabilidade token-a-token)...")
    res_lime = explicar_com_lime(texto_modelo)
    tokens_top = res_lime.get("tokens_que_indicam_fraude", [])[:5]
    if tokens_top:
        print(f"    Tokens mais relevantes: {', '.join(t for t, _ in tokens_top)}")

    # Camada 3 — Heurísticas
    print("  [IA 3/3] Heurísticas de engenharia social...")
    res_heur = analisar_heuristicas(texto_modelo)
    print(f"    Score: {res_heur['score_heuristico']:.1%} | Nível: {res_heur['nivel']}")

    # Score OSINT consolidado
    riscos = [
        v.get("risco", "") for cat in resultados_osint.values()
        if isinstance(cat, dict)
        for v in cat.values()
        if isinstance(v, dict)
    ]
    score_osint = (
        1.0 if "crítico" in riscos else
        0.7 if "alto" in riscos else
        0.3 if "médio" in riscos else 0.1
    )

    # Score unificado
    res_score = score_unificado(score_bert, score_osint, res_heur["score_heuristico"])
    print(f"\n  Score final  : {res_score['score_final']:.1%}")
    print(f"  Veredicto    : {res_score['veredicto']}")
    print(f"  Fórmula      : {res_score['formula']}")

    resultado = {
        "gerado_em": agora_iso(),
        "bert": res_bert,
        "lime": res_lime,
        "heuristicas": res_heur,
        "score_osint": score_osint,
        "score_unificado": res_score,
        "referencias_xai": [
            "Ribeiro et al. (2016) — LIME. KDD.",
            "Devlin et al. (2019) — BERT. NAACL.",
            "Mill (2023) — XAI for fraud detection.",
        ],
    }

    id_novo, _ = proximo_id(raiz)
    reg = salvar_derivado(
        raiz=raiz,
        conteudo=json.dumps(resultado, ensure_ascii=False, indent=2, default=str),
        nome_arquivo=f"{id_novo}_ia_forense.json",
        subpasta="etapa5_ia",
        id_artefato=id_novo,
        etapa="Etapa 5 — IA Interpretável",
        descricao="BERT PT + LIME + Heurísticas + Score unificado",
        derivado_de=ids_base,
        ferramenta=f"modules/ia_forense.py v{VERSAO_PIPELINE}",
    )
    registrar_artefatos(raiz, [reg])

    return resultado
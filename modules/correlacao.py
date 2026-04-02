"""
modules/correlacao.py — Etapa 4: Correlação por grafo

Melhorias desta versão:
  - suporta novas categorias OSINT: dominios, hashes
  - aplica risco/score_osint genericamente a qualquer tipo de nó
  - cria nós de hash dos artefatos primários
  - mantém Louvain + métricas de centralidade
  - gera JSON e PNG registrados na cadeia de custódia

Observação metodológica:
  Esta versão ainda trabalha com entidades agregadas por caso.
  Ou seja, se a Etapa 2 ainda não mantiver um mapeamento fino por artefato,
  as relações ARF -> entidade representam presença agregada no conjunto do caso.
"""

import json
import os
import re

import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from core.custodia import (
    carregar_caso,
    proximo_id,
    salvar_derivado,
    registrar_artefatos,
    novo_registro,
    calcular_hashes,
    agora_iso,
)
from config.settings import VERSAO_PIPELINE


# ── Aparência / tipos ────────────────────────────────────────────────────────

CORES = {
    "IP": "#E24B4A",
    "URL": "#D85A30",
    "dominio": "#A65AD8",
    "email": "#BA7517",
    "chave_pix": "#1D9E75",
    "telefone": "#378ADD",
    "hash": "#444444",
    "artefato": "#7F77DD",
    "e2e_id": "#008B8B",
    "outro": "#888780",
}


def _tipo(label: str) -> str:
    label = str(label or "").strip()

    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", label):
        return "IP"

    if label.lower().startswith(("http://", "https://")):
        return "URL"

    if "@" in label:
        return "email"

    if re.fullmatch(r"[a-fA-F0-9]{64}", label):
        return "hash"

    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", label.lower()):
        return "chave_pix"

    if re.fullmatch(r"E\d{8,}[A-Za-z0-9]{10,}", label):
        return "e2e_id"

    if label.startswith("ARF-"):
        return "artefato"

    # domínio simples
    if "." in label and " " not in label and "/" not in label and "@" not in label:
        return "dominio"

    # telefone
    dig = re.sub(r"\D", "", label)
    if 10 <= len(dig) <= 14:
        return "telefone"

    return "outro"


def _peso_por_risco(risco: str) -> float:
    return {
        "crítico": 1.0,
        "alto": 0.7,
        "médio": 0.4,
        "baixo": 0.1,
    }.get((risco or "").lower(), 0.1)


# ── Helpers do grafo ─────────────────────────────────────────────────────────

def _adicionar_no_se_nao_existir(G: nx.DiGraph, no_id: str, **attrs):
    if no_id not in G:
        G.add_node(no_id, **attrs)
    else:
        G.nodes[no_id].update(attrs)


def _adicionar_aresta_se_nao_existir(
    G: nx.DiGraph,
    origem: str,
    destino: str,
    relacao: str,
    peso: float = 0.1,
):
    if not G.has_edge(origem, destino):
        G.add_edge(origem, destino, relacao=relacao, peso=peso)
    else:
        # mantém o maior peso observado
        G.edges[origem, destino]["peso"] = max(G.edges[origem, destino].get("peso", 0.1), peso)


def _aplicar_risco_categoria(G: nx.DiGraph, resultados_cat: dict):
    """
    Aplica risco e score_osint do OSINT aos nós e às arestas de entrada.
    Funciona para qualquer categoria: IP, URL, domínio, e-mail, telefone, hash etc.
    """
    if not isinstance(resultados_cat, dict):
        return

    for entidade, dados in resultados_cat.items():
        if entidade not in G or not isinstance(dados, dict):
            continue

        risco = dados.get("risco", "baixo")
        score = dados.get("score_osint", 0.0)
        peso = _peso_por_risco(risco)

        G.nodes[entidade]["risco"] = risco
        G.nodes[entidade]["score_osint"] = score

        # guarda alguns campos resumidos úteis para inspeção posterior
        for chave in (
            "vt_malicioso",
            "vt_suspeito",
            "abuseipdb_score",
            "dominio_recente",
            "otx_pulses",
            "voip",
        ):
            if chave in dados:
                G.nodes[entidade][chave] = dados[chave]

        for _, _, edata in G.in_edges(entidade, data=True):
            edata["peso"] = max(edata.get("peso", 0.1), peso)


def _aplicar_comunidades_louvain(G: nx.DiGraph):
    try:
        import community as community_louvain

        if G.number_of_nodes() == 0:
            return

        G_undir = G.to_undirected()
        partic = community_louvain.best_partition(G_undir)

        for no, comunidade in partic.items():
            if no in G:
                G.nodes[no]["comunidade"] = comunidade
    except Exception:
        pass


def _aplicar_metricas_centralidade(G: nx.DiGraph):
    try:
        if G.number_of_nodes() == 0:
            return

        bc = nx.betweenness_centrality(G)
        pr = nx.pagerank(G)

        for no in G.nodes:
            G.nodes[no]["betweenness"] = round(bc.get(no, 0.0), 4)
            G.nodes[no]["pagerank"] = round(pr.get(no, 0.0), 4)
    except Exception:
        pass


def _top_nos_por(G: nx.DiGraph, campo: str, topn: int = 10) -> list[dict]:
    itens = []
    for no, attrs in G.nodes(data=True):
        valor = attrs.get(campo, 0)
        try:
            valor = float(valor)
        except Exception:
            valor = 0.0
        itens.append({
            "id": no,
            "tipo": attrs.get("tipo", "outro"),
            campo: round(valor, 4),
            "risco": attrs.get("risco", ""),
        })
    return sorted(itens, key=lambda x: x[campo], reverse=True)[:topn]


def _metricas_resumo(G: nx.DiGraph) -> dict:
    dist_tipos = {}
    dist_riscos = {}

    for _, attrs in G.nodes(data=True):
        t = attrs.get("tipo", "outro")
        r = attrs.get("risco", "sem_score")
        dist_tipos[t] = dist_tipos.get(t, 0) + 1
        dist_riscos[r] = dist_riscos.get(r, 0) + 1

    comunidades = set()
    for _, attrs in G.nodes(data=True):
        if "comunidade" in attrs:
            comunidades.add(attrs["comunidade"])

    return {
        "total_nos": G.number_of_nodes(),
        "total_arestas": G.number_of_edges(),
        "densidade": round(nx.density(G), 6) if G.number_of_nodes() > 1 else 0.0,
        "componentes_fracos": nx.number_weakly_connected_components(G) if G.number_of_nodes() > 0 else 0,
        "comunidades_total": len(comunidades),
        "distribuicao_tipos": dist_tipos,
        "distribuicao_riscos": dist_riscos,
        "top_betweenness": _top_nos_por(G, "betweenness", 10),
        "top_pagerank": _top_nos_por(G, "pagerank", 10),
        "top_score_osint": _top_nos_por(G, "score_osint", 10),
    }


def _rotulos_reduzidos(G: nx.DiGraph) -> dict:
    rot = {}
    for n in G.nodes:
        s = str(n)
        rot[n] = s[:15] + "…" if len(s) > 15 else s
    return rot


def _gerar_png_grafo(G: nx.DiGraph, caminho_png: str):
    os.makedirs(os.path.dirname(caminho_png), exist_ok=True)

    if G.number_of_nodes() == 0:
        return

    fig, ax = plt.subplots(figsize=(14, 9))
    pos = nx.spring_layout(G, seed=42, k=2.5)

    cores_nos = [CORES.get(G.nodes[n].get("tipo", "outro"), "#888780") for n in G.nodes]
    tamanhos = []
    espessuras = []

    for n in G.nodes:
        pr = G.nodes[n].get("pagerank", 0.0)
        tamanhos.append(350 + (pr * 6000))

    for u, v in G.edges:
        espessuras.append(max(0.8, G.edges[u, v].get("peso", 0.1) * 3.5))

    nx.draw_networkx_nodes(
        G, pos,
        node_color=cores_nos,
        node_size=tamanhos,
        alpha=0.92,
        ax=ax,
    )

    nx.draw_networkx_labels(
        G, pos,
        labels=_rotulos_reduzidos(G),
        font_size=7,
        ax=ax,
    )

    nx.draw_networkx_edges(
        G, pos,
        alpha=0.45,
        width=espessuras,
        arrows=True,
        arrowsize=12,
        ax=ax,
    )

    ax.set_title("Grafo de Correlação de Entidades Forenses", fontsize=13)
    ax.axis("off")
    plt.tight_layout()
    plt.savefig(caminho_png, dpi=160, bbox_inches="tight")
    plt.close()


# ── Execução pública ─────────────────────────────────────────────────────────

def executar(raiz: str, entidades: dict, resultados_osint: dict) -> dict:
    G = nx.DiGraph()
    ids_base = ", ".join(entidades.get("_ids_base", []))

    # 1. Nós dos artefatos base
    for id_arf in entidades.get("_ids_base", []):
        _adicionar_no_se_nao_existir(G, id_arf, tipo="artefato")

    # 2. Entidades agregadas do caso
    grupos = [
        "ips",
        "urls",
        "dominios",
        "emails",
        "telefones",
        "pix_uuid",
        "pix_cpf",
        "e2e_ids",
        "links_html",
    ]

    for grupo in grupos:
        for ent in entidades.get(grupo, []):
            _adicionar_no_se_nao_existir(G, ent, tipo=_tipo(ent), grupo_origem=grupo)

            # Versão atual: relação agregada por caso
            for id_arf in entidades.get("_ids_base", []):
                _adicionar_aresta_se_nao_existir(
                    G,
                    origem=id_arf,
                    destino=ent,
                    relacao=f"contém::{grupo}",
                    peso=0.1,
                )

    # 3. Hashes dos artefatos primários
    caso = carregar_caso(raiz)
    for arf in caso.get("artefatos_primarios", []):
        id_arf = arf.get("id_artefato", "")
        sha = arf.get("hash_sha256", "")
        if id_arf and sha:
            _adicionar_no_se_nao_existir(G, sha, tipo="hash")
            _adicionar_aresta_se_nao_existir(
                G,
                origem=id_arf,
                destino=sha,
                relacao="hash_do_artefato",
                peso=0.2,
            )

    # 4. Relações adicionais úteis: URL -> domínio / e-mail -> domínio
    for url in entidades.get("urls", []):
        dom = None
        if isinstance(resultados_osint.get("urls", {}).get(url), dict):
            dom = resultados_osint["urls"][url].get("dominio")
        if dom:
            _adicionar_no_se_nao_existir(G, dom, tipo="dominio")
            _adicionar_aresta_se_nao_existir(G, url, dom, relacao="resolve_em_dominio", peso=0.2)

    for email in entidades.get("emails", []):
        try:
            dom = email.split("@", 1)[1].lower()
        except Exception:
            dom = ""
        if dom:
            _adicionar_no_se_nao_existir(G, dom, tipo="dominio")
            _adicionar_aresta_se_nao_existir(G, email, dom, relacao="usa_dominio", peso=0.2)

    # 5. Aplicação genérica de risco OSINT
    _aplicar_risco_categoria(G, resultados_osint.get("ips", {}))
    _aplicar_risco_categoria(G, resultados_osint.get("urls", {}))
    _aplicar_risco_categoria(G, resultados_osint.get("dominios", {}))
    _aplicar_risco_categoria(G, resultados_osint.get("emails", {}))
    _aplicar_risco_categoria(G, resultados_osint.get("telefones", {}))
    _aplicar_risco_categoria(G, resultados_osint.get("hashes", {}))

    # 6. Comunidades e métricas
    _aplicar_comunidades_louvain(G)
    _aplicar_metricas_centralidade(G)

    # 7. PNG
    id_png, _ = proximo_id(raiz)
    png_path = os.path.join(raiz, "etapa4_correlacao", f"{id_png}_grafo.png")
    _gerar_png_grafo(G, png_path)

    # 8. JSON estruturado
    grafo_dict = {
        "gerado_em": agora_iso(),
        "nos": [{"id": n, **G.nodes[n]} for n in G.nodes],
        "arestas": [{"origem": u, "destino": v, **G.edges[u, v]} for u, v in G.edges],
        "metricas": _metricas_resumo(G),
    }

    id_json, _ = proximo_id(raiz)
    reg_json = salvar_derivado(
        raiz=raiz,
        conteudo=json.dumps(grafo_dict, ensure_ascii=False, indent=2, default=str),
        nome_arquivo=f"{id_json}_grafo.json",
        subpasta="etapa4_correlacao",
        id_artefato=id_json,
        etapa="Etapa 4 — Correlação",
        descricao="Grafo JSON com risco, centralidade e comunidades",
        derivado_de=ids_base,
        ferramenta=f"modules/correlacao.py v{VERSAO_PIPELINE}",
    )
    registrar_artefatos(raiz, [reg_json])

    # 9. Registro do PNG
    if os.path.isfile(png_path):
        sha256, md5 = calcular_hashes(png_path)
        reg_png = novo_registro(
            id_artefato=id_png,
            etapa="Etapa 4 — Correlação",
            tipo="derivado",
            descricao="Grafo PNG",
            nome_arquivo=os.path.basename(png_path),
            caminho_relativo=f"etapa4_correlacao/{os.path.basename(png_path)}",
            derivado_de=ids_base,
            tamanho=os.path.getsize(png_path),
            sha256=sha256,
            md5=md5,
            status="OK",
        )
        registrar_artefatos(raiz, [reg_png])

    print(
        f"  Grafo: {G.number_of_nodes()} nós, "
        f"{G.number_of_edges()} arestas → {png_path}"
    )

    return grafo_dict
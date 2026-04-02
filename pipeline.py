"""
pipeline.py — Orquestrador principal v3.0.0
Pipeline Investigativo Forense — TCC-II PUC Minas

Uso:
  python pipeline.py                          # fluxo completo
  python pipeline.py --raiz casos/caso_XXX   # retoma caso existente
  python pipeline.py --raiz casos/caso_XXX --etapa 3  # retoma etapa específica
"""

import os, sys, json, shutil, argparse, datetime, textwrap

from config.settings import (
    ANALISTA, ORIENTADOR, INSTITUICAO, NORMA,
    VERSAO_PIPELINE, TIPOS_CASO, SUBPASTAS,
    PASTA_CASOS, CAMPOS_CSV,
)
from core.custodia import (
    calcular_hashes, verificar_integridade,
    csv_path, caso_json_path, ler_registros,
    registrar_artefatos, proximo_id,
    carregar_caso, atualizar_etapa,
    agora_iso, agora_display, novo_registro,
    salvar_derivado,
)

# ── Interface ─────────────────────────────────────────────────────────────────
def titulo(t): print(); print("═"*70); print(f"  {t}"); print("═"*70)
def secao(t):  print(); print("─"*70); print(f"  {t}"); print("─"*70)
def ok(t):     print(f"  [OK]   {t}")
def erro(t):   print(f"  [ERR]  {t}")
def info(t):   print(f"  {t}")
def aviso(t):  print(f"  [!]    {t}")

EXT_MAP = {
    ".txt":"Texto (.txt)", ".log":"Log", ".csv":"CSV",
    ".eml":"E-mail (.eml)", ".msg":"E-mail (.msg)",
    ".pdf":"PDF", ".html":"HTML", ".htm":"HTML",
    ".png":"Imagem PNG", ".jpg":"Imagem JPEG", ".jpeg":"Imagem JPEG",
}

# ══════════════════════════════════════════════════════════════════════════════
# ETAPA 1 — Recepção, Anonimização e Preservação
# ══════════════════════════════════════════════════════════════════════════════

def etapa1(pasta_casos: str) -> str:
    titulo("ETAPA 1 — RECEPÇÃO, ANONIMIZAÇÃO E PRESERVAÇÃO")
    info(f"Analista   : {ANALISTA}")
    info(f"Instituição: {INSTITUICAO}")
    info(f"Norma      : {NORMA}")
    info(f"Início     : {agora_display()}")

    # Tipo do caso
    secao("Tipo do caso")
    for k, v in TIPOS_CASO.items(): info(f"  [{k}] {v}")
    print()
    while True:
        escolha = input("  Selecione: ").strip()
        if escolha in TIPOS_CASO: tipo_caso = TIPOS_CASO[escolha]; break
        erro("Opção inválida.")

    ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    raiz = os.path.join(pasta_casos, f"caso_{ts}")
    for sub in SUBPASTAS: os.makedirs(os.path.join(raiz, sub), exist_ok=True)
    ok(f"Pasta criada: {raiz}")

    # Coleta de artefatos
    secao("Informar artefatos")
    info("Caminho de arquivo ou URL. Digite 'fim' para encerrar.\n")
    entradas, seq = [], 1
    while True:
        e = input(f"  Artefato {seq:02d}: ").strip().strip('"').strip("'")
        if e.lower() == "fim": break
        if e: entradas.append(e); seq += 1

    if not entradas: erro("Nenhum artefato."); sys.exit(1)

    # Preservação
    secao("Preservando e anonimizando")
    registros, artefatos_primarios = [], []
    seq = 1

    for entrada in entradas:
        id_arf = f"ARF-{seq:03d}"
        print()
        info(f"┌─ [{id_arf}] {os.path.basename(entrada) if os.path.isfile(entrada) else entrada}")

        # URL
        if entrada.startswith("http://") or entrada.startswith("https://"):
            reg = novo_registro(
                id_artefato=id_arf, etapa="Etapa 1 — Preservação",
                tipo="primário (URL)", descricao="URL para análise OSINT",
                nome_arquivo=entrada, caminho_relativo="—",
                status="Registrada", observacoes="Etapa 3 — OSINT",
            )
            ok("URL registrada.")
            registros.append(reg)
            artefatos_primarios.append({
                "id_artefato": id_arf, "nome_arquivo": entrada,
                "caminho_trabalho": "", "tipo": "URL",
                "hash_sha256": "", "status": "Registrada",
            })
            seq += 1; continue

        # Arquivo não encontrado
        if not os.path.isfile(entrada):
            reg = novo_registro(
                id_artefato=id_arf, etapa="Etapa 1 — Preservação",
                tipo="primário", descricao="Não localizado",
                nome_arquivo="", caminho_relativo="",
                status="ERRO", observacoes="Verifique o caminho",
            )
            erro(f"Não encontrado: {entrada}"); registros.append(reg); seq += 1; continue

        # Arquivo válido
        nome    = os.path.basename(entrada)
        ext     = os.path.splitext(nome)[1].lower()
        tamanho = os.path.getsize(entrada)
        tipo_a  = EXT_MAP.get(ext, f"Arquivo ({ext})")
        nome_arf = f"{id_arf}_{nome}"

        info("│  Calculando hashes...")
        sha256, md5 = calcular_hashes(entrada)
        ok(f"│  SHA-256 : {sha256}")
        ok(f"│  MD5     : {md5}")
        ok(f"│  Tamanho : {tamanho:,} bytes")

        def copiar(sub, rdonly=True):
            dst = os.path.join(raiz, sub, nome_arf)
            shutil.copy2(entrada, dst)
            ok_int = verificar_integridade(dst, sha256)
            if rdonly and ok_int: os.chmod(dst, 0o444)
            return ok_int

        i_orig   = copiar("originais"); ok(f"│  Original : {'íntegra ✓' if i_orig else 'FALHA'}")
        i_backup = copiar("backup");    ok(f"│  Backup   : {'íntegra ✓' if i_backup else 'FALHA'}")
        copiar("trabalho", rdonly=False); ok("│  Trabalho : disponível ✓")

        status = "OK" if (i_orig and i_backup) else "ATENÇÃO"
        reg = novo_registro(
            id_artefato=id_arf, etapa="Etapa 1 — Preservação",
            tipo="primário", descricao=tipo_a, nome_arquivo=nome_arf,
            caminho_relativo=f"originais/{nome_arf}",
            tamanho=tamanho, sha256=sha256, md5=md5,
            int_orig="OK" if i_orig else "FALHA",
            int_backup="OK" if i_backup else "FALHA",
            status=status,
        )
        info(f"└─ [{id_arf}] {status}")
        registros.append(reg)
        artefatos_primarios.append({
            "id_artefato"     : id_arf,
            "nome_arquivo"    : nome_arf,
            "caminho_trabalho": os.path.join(raiz, "trabalho", nome_arf),
            "tipo"            : tipo_a,
            "hash_sha256"     : sha256,
            "status"          : status,
        })
        seq += 1

    # Salva CSV e caso.json
    registrar_artefatos(raiz, registros)
    caso_dados = {
        "id_caso"            : ts,
        "tipo_caso"          : tipo_caso,
        "raiz"               : raiz,
        "analista"           : ANALISTA,
        "orientador"         : ORIENTADOR,
        "instituicao"        : INSTITUICAO,
        "norma"              : NORMA,
        "criado_em"          : agora_iso(),
        "etapa_atual"        : 1,
        "proximo_arf_seq"    : seq,
        "artefatos_primarios": artefatos_primarios,
    }
    with open(caso_json_path(raiz), "w", encoding="utf-8") as f:
        json.dump(caso_dados, f, ensure_ascii=False, indent=2)

    gerar_doc_custodia(raiz, ts, tipo_caso)

    titulo("ETAPA 1 CONCLUÍDA")
    ok_ct = sum(1 for r in registros if r["status"] == "OK")
    info(f"Artefatos OK : {ok_ct} / {len(registros)}")
    info(f"Término      : {agora_display()}")
    aviso("NÃO modifique as pastas originais/ e backup/")
    info(f"\nPróximo → python pipeline.py --raiz {raiz} --etapa 2")
    print("═"*70)
    return raiz


# ══════════════════════════════════════════════════════════════════════════════
# ETAPAS 2–6
# ══════════════════════════════════════════════════════════════════════════════

def etapa2(raiz: str) -> dict:
    secao("ETAPA 2 — PRÉ-PROCESSAMENTO E EXTRAÇÃO")
    from modules import extracao
    caso = carregar_caso(raiz)
    entidades = extracao.executar(raiz)
    atualizar_etapa(raiz, 2)
    gerar_doc_custodia(raiz, caso["id_caso"], caso["tipo_caso"])
    info(f"Término Etapa 2: {agora_display()}")
    return entidades

def etapa3(raiz: str, entidades: dict) -> dict:
    secao("ETAPA 3 — OSINT ENRIQUECIDO")
    from modules import osint
    caso = carregar_caso(raiz)
    resultados = osint.executar(raiz, entidades)
    atualizar_etapa(raiz, 3)
    gerar_doc_custodia(raiz, caso["id_caso"], caso["tipo_caso"])
    info(f"Término Etapa 3: {agora_display()}")
    return resultados

def etapa4(raiz: str, entidades: dict, resultados_osint: dict) -> dict:
    secao("ETAPA 4 — CORRELAÇÃO (GRAFO)")
    from modules import correlacao
    caso = carregar_caso(raiz)
    grafo = correlacao.executar(raiz, entidades, resultados_osint)
    atualizar_etapa(raiz, 4)
    gerar_doc_custodia(raiz, caso["id_caso"], caso["tipo_caso"])
    info(f"Término Etapa 4: {agora_display()}")
    return grafo

def etapa5(raiz: str, entidades: dict, resultados_osint: dict) -> dict:
    secao("ETAPA 5 — IA INTERPRETÁVEL (BERT + LIME + Heurísticas)")
    from modules import ia_forense
    caso = carregar_caso(raiz)
    resultado = ia_forense.executar(raiz, entidades, resultados_osint)
    atualizar_etapa(raiz, 5)
    gerar_doc_custodia(raiz, caso["id_caso"], caso["tipo_caso"])
    info(f"Término Etapa 5: {agora_display()}")
    return resultado

def etapa5b_llm(raiz: str, entidades: dict, resultados_osint: dict,
                grafo: dict, resultado_ia: dict) -> dict:
    """
    Etapa 5b — Correlação contextual e semântica via LLM.
    Detecta inconsistências entre artefatos que BERT + OSINT + heurísticas
    não capturam isoladamente.

    Exemplos de inconsistências detectadas:
      - Boleto menciona Banco Inter mas infraestrutura é de outro provedor
      - Domínio criado há 3 dias mas e-mail alega empresa de 20 anos
      - IP de São Paulo mas DDD do telefone é de Recife
    """
    secao("ETAPA 5b — CORRELAÇÃO CONTEXTUAL E SEMÂNTICA (LLM)")
    from modules.correlacao_llm import executar as executar_llm
    caso = carregar_caso(raiz)

    resultado = executar_llm(
        raiz             = raiz,
        entidades        = entidades,
        resultados_osint = resultados_osint,
        grafo            = grafo,
        resultado_ia     = resultado_ia,
        nome_prompt      = "correlacao_contextual",  # editável em prompts/prompts.json
    )

    atualizar_etapa(raiz, 5)
    gerar_doc_custodia(raiz, caso["id_caso"], caso["tipo_caso"])
    info(f"Término Etapa 5b: {agora_display()}")
    return resultado

def etapa6(raiz: str, entidades: dict, resultados_osint: dict, resultado_ia: dict, resultado_llm: dict):
    secao("ETAPA 6 — LAUDO PERICIAL PDF")
    from modules import relatorio
    caso = carregar_caso(raiz)
    relatorio.executar(raiz, caso, entidades, resultados_osint, resultado_ia, resultado_llm)
    atualizar_etapa(raiz, 6)
    info(f"Término Etapa 6: {agora_display()}")


# ══════════════════════════════════════════════════════════════════════════════
# Documento formal de cadeia de custódia (atualizado a cada etapa)
# ══════════════════════════════════════════════════════════════════════════════

def gerar_doc_custodia(raiz, id_caso, tipo_caso):
    registros = ler_registros(raiz)
    L = []
    def w(t=""): L.append(t)
    w("="*70); w("DOCUMENTO DE CADEIA DE CUSTÓDIA — EVIDÊNCIA DIGITAL")
    w(f"Conformidade: {NORMA}"); w("="*70)
    w(f"Instituição : {INSTITUICAO}")
    w(f"Analista    : {ANALISTA}")
    w(f"ID do caso  : {id_caso}")
    w(f"Tipo        : {tipo_caso}")
    w(f"Atualizado  : {agora_display()}")
    w()
    por_etapa, ordem = {}, []
    for r in registros:
        e = r.get("etapa_origem", "Sem etapa")
        if e not in por_etapa: por_etapa[e]=[]; ordem.append(e)
        por_etapa[e].append(r)
    for etapa in ordem:
        w("─"*70); w(f"  {etapa.upper()}"); w("─"*70)
        for r in por_etapa[etapa]:
            w(); w(f"  ID         : {r['id_artefato']}")
            w(f"  Tipo       : {r['tipo_artefato']}")
            w(f"  Descrição  : {r['descricao']}")
            if r['derivado_de']:  w(f"  Derivado de: {r['derivado_de']}")
            if r['hash_sha256']:  w(f"  SHA-256    : {r['hash_sha256']}")
            w(f"  Data/hora  : {r['data_hora']}")
            w(f"  Status     : {r['status']}")
            w("  "+"·"*60)
    w(); w("─"*70); w("  RESUMO")
    w(f"  Total      : {len(registros)}")
    w(f"  Primários  : {sum(1 for r in registros if 'primário' in r.get('tipo_artefato',''))}")
    w(f"  Derivados  : {sum(1 for r in registros if r.get('tipo_artefato')=='derivado')}")
    w(f"  Status OK  : {sum(1 for r in registros if r['status']=='OK')}")
    w("="*70)
    with open(os.path.join(raiz, "cadeia_custodia.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))


def confirmar_continuidade(proxima_etapa: str) -> None:
    while True:
        resp = input(f"\n  Deseja continuar para {proxima_etapa}? [s/n]: ").strip().lower()
        if resp in ("s", "sim"):
            return
        if resp in ("n", "nao", "não"):
            print("\n  Execução interrompida pelo usuário.")
            raise KeyboardInterrupt
        print("  Resposta inválida. Digite 's' ou 'n'.")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def carregar_estado_existente(raiz: str):
    import os
    import json

    entidades = {}
    resultados_osint = {}
    resultado_ia = {}

    pasta_e2 = os.path.join(raiz, "etapa2_extracao")
    pasta_e3 = os.path.join(raiz, "etapa3_osint")
    pasta_e5 = os.path.join(raiz, "etapa5_ia")

    # ETAPA 2
    if os.path.isdir(pasta_e2):
        for arq in os.listdir(pasta_e2):
            if "entidades_agregadas" in arq and arq.endswith(".json"):
                with open(os.path.join(pasta_e2, arq), encoding="utf-8") as f:
                    entidades = json.load(f).get("entidades", {})

    # ETAPA 3
    if os.path.isdir(pasta_e3):
        for arq in os.listdir(pasta_e3):
            if arq.endswith(".json"):
                with open(os.path.join(pasta_e3, arq), encoding="utf-8") as f:
                    dados = json.load(f).get("dados", {})
                    if "ips" in arq:
                        resultados_osint.setdefault("ips", {}).update(dados)
                    elif "urls" in arq:
                        resultados_osint.setdefault("urls", {}).update(dados)
                    elif "telefones" in arq:
                        resultados_osint.setdefault("telefones", {}).update(dados)

    # ETAPA 5
    if os.path.isdir(pasta_e5):
        for arq in os.listdir(pasta_e5):
            if "ia_forense" in arq and arq.endswith(".json"):
                with open(os.path.join(pasta_e5, arq), encoding="utf-8") as f:
                    resultado_ia = json.load(f)

    return entidades, resultados_osint, resultado_ia

def main():
    parser = argparse.ArgumentParser(description="Pipeline Investigativo Forense v3.0")
    parser.add_argument("--raiz",  help="Pasta do caso existente (pula Etapa 1)")
    parser.add_argument("--etapa", type=int, default=1, help="Etapa inicial (1-6)")
    args = parser.parse_args()

    os.makedirs(PASTA_CASOS, exist_ok=True)
    titulo(f"PIPELINE INVESTIGATIVO FORENSE v{VERSAO_PIPELINE}")
    info(f"Analista: {ANALISTA} | {INSTITUICAO}")

    raiz             = args.raiz
    etapa_inicio     = args.etapa

    if raiz and etapa_inicio > 1:
        entidades, resultados_osint, resultado_ia = carregar_estado_existente(raiz)

    entidades        : dict = {}
    resultados_osint : dict = {}
    grafo            : dict = {}
    resultado_llm    : dict = {}
    resultado_ia     : dict = {}

    try:
        if etapa_inicio <= 1 or not raiz:
            raiz = etapa1(PASTA_CASOS)
            confirmar_continuidade("a Etapa 2")

        if etapa_inicio <= 2:
            entidades = etapa2(raiz)
            confirmar_continuidade("a Etapa 3")

        if etapa_inicio <= 3:
            resultados_osint = etapa3(raiz, entidades)
            confirmar_continuidade("a Etapa 4")

        if etapa_inicio <= 4:
            grafo = etapa4(raiz, entidades, resultados_osint)
            confirmar_continuidade("a Etapa 5")

        if etapa_inicio <= 5:
            resultado_ia = etapa5(raiz, entidades, resultados_osint)
            confirmar_continuidade("a Etapa 5b — LLM")

            resultado_llm = etapa5b_llm(
                raiz,
                entidades,
                resultados_osint,
                grafo,
                resultado_ia
            )
            confirmar_continuidade("a Etapa 6")

        else:
            resultado_llm = {}

        if etapa_inicio <= 6:
            etapa6(
                raiz,
                entidades,
                resultados_osint,
                resultado_ia,
                resultado_llm
            )

        titulo("PIPELINE CONCLUÍDO")
        info(f"Pasta       : {raiz}/")
        info(f"Custódia CSV: {csv_path(raiz)}")
        info(f"Custódia TXT: {raiz}/cadeia_custodia.txt")
        info(f"Laudo       : {raiz}/etapa6_relatorio/")
        info(f"Término     : {agora_display()}")
        print("═"*70)

    except KeyboardInterrupt:
        print("\n\n  Interrompido. Retome com:")
        if raiz: print(f"  python pipeline.py --raiz {raiz} --etapa <N>")
        sys.exit(0)
    except Exception as e:
        erro(f"Erro inesperado: {e}")
        import traceback; traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()

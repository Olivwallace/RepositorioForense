"""
parsers/parser_whatsapp.py
Parse do formato de export do WhatsApp (.txt).
Formato: [DD/MM/AAAA, HH:MM:SS] Remetente: mensagem
"""

import re

PATTERN = re.compile(
    r"\[(\d{2}/\d{2}/\d{4}),?\s(\d{2}:\d{2}(?::\d{2})?)\]\s([^:]+):\s(.+)"
)

def parse(texto: str) -> list[dict]:
    """
    Retorna lista de mensagens estruturadas:
    [{"data": "29/03/2026", "hora": "14:23:01",
      "remetente": "Suporte Banco", "mensagem": "..."}]
    """
    mensagens = []
    for linha in texto.splitlines():
        m = PATTERN.match(linha.strip())
        if m:
            mensagens.append({
                "data"     : m.group(1),
                "hora"     : m.group(2),
                "remetente": m.group(3).strip(),
                "mensagem" : m.group(4).strip(),
            })
    return mensagens

def texto_plano(mensagens: list[dict]) -> str:
    """Reconstrói texto plano para extração de entidades."""
    return "\n".join(
        f"[{m['data']} {m['hora']}] {m['remetente']}: {m['mensagem']}"
        for m in mensagens
    )

def remetentes_suspeitos(mensagens: list[dict], nome_vitima: str = "") -> list[str]:
    """
    Identifica remetentes que não são a vítima.
    Útil para separar mensagens do golpista das respostas da vítima.
    """
    remetentes = set(m["remetente"] for m in mensagens)
    if nome_vitima:
        remetentes.discard(nome_vitima)
    return list(remetentes)

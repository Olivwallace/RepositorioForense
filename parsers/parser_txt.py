"""parsers/parser_txt.py — Texto puro, log, CSV e exports WhatsApp."""
import os
from parsers.parser_whatsapp import parse as _parse_wa, texto_plano

def parse(caminho: str) -> dict:
    with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
        conteudo = f.read()
    # Detecta se é export do WhatsApp pelo padrão [DD/MM/AAAA
    import re
    eh_whatsapp = bool(re.search(r"\[\d{2}/\d{2}/\d{4}", conteudo[:200]))
    if eh_whatsapp:
        msgs = _parse_wa(conteudo)
        return {"texto": texto_plano(msgs), "metadados": {"formato": "whatsapp_export", "mensagens": len(msgs)}, "extras": {"mensagens": msgs}}
    return {"texto": conteudo, "metadados": {"formato": "texto_puro", "linhas": conteudo.count("\n")}, "extras": {}}

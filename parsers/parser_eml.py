"""
parsers/parser_eml.py — E-mail .eml com headers SMTP e corpo.

Regra forense para IA:
- Preserva cabeçalhos completos em extras["cabecalhos"]
- Para o campo "corpo", prioriza o conteúdo que o usuário efetivamente visualiza
- Se houver HTML relevante, converte HTML -> texto visível
- Se o text/plain for apenas placeholder curto ("o html não foi carregado..."),
  usa o HTML como corpo principal
"""

import email
from email import policy as ep
import re


def _limpar_texto(txt: str) -> str:
    txt = txt or ""
    txt = txt.replace("\xa0", " ")
    txt = re.sub(r"\r\n?", "\n", txt)
    txt = re.sub(r"[ \t]+", " ", txt)
    txt = re.sub(r"\n{3,}", "\n\n", txt)
    return txt.strip()


def _html_para_texto(html: str) -> str:
    if not html:
        return ""
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, "html.parser")

        # remove lixo não visível
        for tag in soup(["script", "style", "head", "title", "meta", "noscript"]):
            tag.decompose()

        texto = soup.get_text(separator="\n", strip=True)
        return _limpar_texto(texto)
    except Exception:
        # fallback bruto
        texto = re.sub(r"<[^>]+>", " ", html)
        return _limpar_texto(texto)


def _parece_placeholder(txt: str) -> bool:
    t = _limpar_texto(txt).lower()
    placeholders = [
        "o html nao foi carregado corretamente",
        "o html não foi carregado corretamente",
        "html not loaded",
        "this message requires html",
    ]
    return (len(t) <= 80) or any(p in t for p in placeholders)


def parse(caminho: str) -> dict:
    with open(caminho, "rb") as f:
        msg = email.message_from_binary_file(f, policy=ep.default)

    headers = {
        "from": str(msg.get("From", "")),
        "to": str(msg.get("To", "")),
        "reply-to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "x-originating-ip": str(msg.get("X-Originating-IP", "")),
        "received": [str(h) for h in msg.get_all("Received", [])],
        "message-id": str(msg.get("Message-ID", "")),
        "return-path": str(msg.get("Return-Path", "")),
    }

    corpo_plain = ""
    corpo_html = ""

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                continue

            ct = part.get_content_type()

            try:
                conteudo = part.get_content() or ""
            except Exception:
                conteudo = ""

            if ct == "text/plain":
                corpo_plain += "\n" + str(conteudo)
            elif ct == "text/html":
                corpo_html += "\n" + str(conteudo)
    else:
        ct = msg.get_content_type()
        conteudo = msg.get_content() or ""
        if ct == "text/html":
            corpo_html = str(conteudo)
        else:
            corpo_plain = str(conteudo)

    corpo_plain = _limpar_texto(corpo_plain)
    corpo_html_texto = _html_para_texto(corpo_html)

    # Regra principal:
    # se HTML existir e o plain for placeholder/fraco, prioriza HTML
    if corpo_html_texto and (_parece_placeholder(corpo_plain) or len(corpo_html_texto) > len(corpo_plain) * 2):
        corpo = corpo_html_texto
        corpo_fonte = "html_renderizado"
    else:
        corpo = corpo_plain or corpo_html_texto
        corpo_fonte = "plain" if corpo_plain else "html_renderizado"

    texto = " ".join(
        str(v) for v in headers.values()
        if isinstance(v, str) and v
    ) + "\n" + corpo

    return {
        "texto": texto.strip(),
        "metadados": {
            "formato": "email",
            "corpo_fonte": corpo_fonte,
        },
        "extras": {
            "cabecalhos": headers,
            "corpo": corpo,
            "corpo_plain": corpo_plain,
            "corpo_html_texto": corpo_html_texto,
        },
    }
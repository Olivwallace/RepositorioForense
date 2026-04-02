"""
parsers/__init__.py — roteador automático de parser por extensão
"""

import os

from config.settings import (
    EXT_TEXTO,
    EXT_EMAIL,
    EXT_PDF,
    EXT_HTML,
    EXT_IMAGEM,
)

from parsers import parser_txt
from parsers import parser_eml
from parsers import parser_pdf
from parsers import parser_html
from parsers import parser_imagem


def extrair_texto(caminho: str) -> dict:
    """
    Escolhe automaticamente o parser com base na extensão do arquivo.
    Retorna sempre um dict no formato:
    {
        "texto": str,
        "metadados": dict,
        "extras": dict
    }
    """
    ext = os.path.splitext(caminho)[1].lower()

    if ext in EXT_TEXTO:
        return parser_txt.parse(caminho)

    if ext in EXT_EMAIL:
        return parser_eml.parse(caminho)

    if ext in EXT_PDF:
        return parser_pdf.parse(caminho)

    if ext in EXT_HTML:
        return parser_html.parse(caminho)

    if ext in EXT_IMAGEM:
        return parser_imagem.parse(caminho)

    return {
        "texto": "",
        "metadados": {
            "formato": "desconhecido",
            "extensao": ext,
        },
        "extras": {},
        "erro": f"Extensão não suportada: {ext}",
    }
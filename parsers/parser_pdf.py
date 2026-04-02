"""parsers/parser_pdf.py — PDF com PyMuPDF + fallback OCR."""
def parse(caminho: str) -> dict:
    try:
        import fitz
        doc = fitz.open(caminho)
        texto = "\n".join(p.get_text() for p in doc).strip()
        if texto:
            return {"texto": texto, "metadados": {"formato": "pdf", "paginas": len(doc)}, "extras": {}}
    except Exception:
        pass
    # Fallback OCR
    try:
        import fitz, pytesseract
        from PIL import Image
        import io
        doc = fitz.open(caminho)
        partes = []
        for pagina in doc:
            pix = pagina.get_pixmap(dpi=200)
            img = Image.open(io.BytesIO(pix.tobytes("png")))
            partes.append(pytesseract.image_to_string(img, lang="por+eng"))
        return {"texto": "\n".join(partes).strip(), "metadados": {"formato": "pdf_ocr"}, "extras": {}}
    except Exception as e:
        return {"texto": "", "metadados": {}, "extras": {}, "erro": str(e)}

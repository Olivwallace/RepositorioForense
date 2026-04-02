"""parsers/parser_imagem.py — OCR Tesseract + QR Code pyzbar."""
def parse(caminho: str) -> dict:
    texto, qrcodes = "", []
    try:
        from PIL import Image
        import pytesseract
        img   = Image.open(caminho)
        texto = pytesseract.image_to_string(img, lang="por+eng").strip()
    except Exception:
        pass
    try:
        import cv2
        from pyzbar.pyzbar import decode
        img_cv = cv2.imread(caminho)
        qrcodes = [d.data.decode("utf-8", errors="ignore") for d in decode(img_cv)]
    except Exception:
        pass
    return {"texto": texto, "metadados": {"formato": "imagem"}, "extras": {"qrcodes": qrcodes}}

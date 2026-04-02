"""parsers/parser_html.py — HTML com BeautifulSoup: links, forms, scripts."""
def parse(caminho: str) -> dict:
    try:
        from bs4 import BeautifulSoup
        with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
            soup = BeautifulSoup(f.read(), "lxml")
        links   = [a.get("href","") for a in soup.find_all("a", href=True)]
        scripts = [s.get("src","") for s in soup.find_all("script", src=True)]
        forms   = [f.get("action","") for f in soup.find_all("form", action=True)]
        texto   = soup.get_text(separator=" ", strip=True)
        return {"texto": texto, "metadados": {"formato": "html"}, "extras": {"links": links, "scripts": scripts, "forms": forms}}
    except Exception as e:
        return {"texto": "", "metadados": {}, "extras": {}, "erro": str(e)}

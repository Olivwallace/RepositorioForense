"""
core/osint_cache.py — Cache SQLite para consultas OSINT (TTL 24h)
Zero re-consultas. SQLite: zero-config, roda no Windows sem instalação extra.
"""

import sqlite3, json, time, os, hashlib
from config.settings import OSINT_CACHE_TTL

DB_PATH = os.path.join("core", "osint_cache.db")

def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.execute(
        "CREATE TABLE IF NOT EXISTS cache "
        "(chave TEXT PRIMARY KEY, dados TEXT, ts REAL)"
    )
    c.commit()
    return c

def _chave(tipo: str, valor: str) -> str:
    return hashlib.sha256(f"{tipo}:{valor}".encode()).hexdigest()

def get(tipo: str, valor: str) -> dict | None:
    try:
        with _conn() as c:
            r = c.execute(
                "SELECT dados, ts FROM cache WHERE chave=?",
                (_chave(tipo, valor),)
            ).fetchone()
        if r and (time.time() - r[1]) < OSINT_CACHE_TTL:
            return json.loads(r[0])
    except Exception:
        pass
    return None

def set(tipo: str, valor: str, dados: dict):
    try:
        with _conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO cache VALUES (?,?,?)",
                (_chave(tipo, valor), json.dumps(dados, default=str), time.time())
            )
    except Exception:
        pass

def limpar_expirados():
    try:
        with _conn() as c:
            c.execute("DELETE FROM cache WHERE ts < ?",
                      (time.time() - OSINT_CACHE_TTL,))
    except Exception:
        pass

def stats() -> dict:
    try:
        with _conn() as c:
            total  = c.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
            validos = c.execute(
                "SELECT COUNT(*) FROM cache WHERE ts >= ?",
                (time.time() - OSINT_CACHE_TTL,)
            ).fetchone()[0]
        return {"total": total, "validos": validos}
    except Exception:
        return {"total": 0, "validos": 0}

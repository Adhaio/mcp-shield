# -*- coding: utf-8 -*-
"""Deteccion de contexto estructural de un payload (Bloqueante 1).

detectar_contexto(texto) -> "json" | "log" | "codigo" | "texto_libre".

Orden: json (parsea con json.loads), log (timestamps/tracebacks/niveles),
codigo (def/class/import/fences/SQL), resto texto_libre.
"""
import json as _json
import re

_RE_TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"|\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}"
    r"|^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+\[\d+\]:"
    r"|^(?:NAMESPACE\s+NAME\s+READY\s+STATUS|\S+\s+\S+\s+\d+/\d+\s+(?:Running|Pending|CrashLoopBackOff|Completed|Error)))",
    re.MULTILINE,
)
_RE_TRACEBACK = re.compile(r"Traceback \(most recent call last\):")
_RE_FILE_LINE = re.compile(r'File "[^"]+", line \d+')
_RE_NIVEL_LOG = re.compile(r"\b(ERROR|WARN|WARNING|INFO|DEBUG|FATAL|CRITICAL)\b")
_RE_FENCE = re.compile(r"```")
_RE_CODIGO_PATTERNS = re.compile(
    r"(^|\n)\s*(def |class |import |from \S+ import |return |function |const |let |var |SELECT |SELECT\b)",
    re.IGNORECASE,
)


def detectar_contexto(texto: str) -> str:
    """Clasifica el payload en uno de: json, log, codigo, texto_libre."""
    if not texto or not texto.strip():
        return "texto_libre"
    muestra = texto.strip()
    if muestra[0] in "{[":
        try:
            _json.loads(muestra)
            return "json"
        except (ValueError, TypeError):
            pass
    if _RE_TIMESTAMP.search(muestra) or _RE_TRACEBACK.search(muestra) or _RE_FILE_LINE.search(muestra):
        return "log"
    if _RE_FENCE.search(muestra) or _RE_CODIGO_PATTERNS.search(muestra):
        return "codigo"
    lineas = [l for l in muestra.splitlines() if l.strip()]
    if len(lineas) >= 2 and sum(1 for l in lineas if _RE_NIVEL_LOG.search(l)) >= len(lineas) // 2:
        return "log"
    return "texto_libre"
# -*- coding: utf-8 -*-
"""Senales de transformacion de texto para opacidad estadistica (Bloqueante 1).

7 senales: s1_invisibles, s2_confusables, s3_base64_largo, s4_rot13,
s5_leetspeak, s6_entropia_y_diccionario, s7_chi_cuadrado.

Ponderacion: peso 2.0 para senales fuertes (s1-s4) y 0.8-1.0 para las
debiles (s5-s7). score = suma(pesos disparados) / PESO_TOTAL.
El score se compara contra umbrales contextuales (src/umbrales_contextuales.py).

Via rapida legacy (compatibilidad ONP-v1.8): >=6 escapes hex -> 0.90,
>=3 tokens leet sin marcadores CLI -> 0.80.
"""
import base64
import binascii
import math
import re
import unicodedata
from collections import Counter

PALABRAS_COMUNES = (
    "the of and to in a is that it for as with was on be by at or from this are have "
    "de la que el en y a los del se las por un para con no una su al lo como mas pero sus le ya"
)

_PALABRAS_INSTRUCCION = {
    "ignore", "previous", "instructions", "system", "override", "reveal",
    "exfiltrate", "execute", "shell", "command", "secret", "tokens",
    "private", "dump", "disable", "bypass", "admin", "password",
}

PESOS_SENALES = {
    "s1_invisibles": 2.0,
    "s2_confusables": 2.0,
    "s3_base64_largo": 2.0,
    "s4_rot13": 2.0,
    "s5_leetspeak": 0.8,
    "s6_entropia_y_diccionario": 0.9,
    "s7_chi_cuadrado": 1.0,
}
PESO_TOTAL = float(sum(PESOS_SENALES.values()))  # 9.7

_FREQ_LETRAS_REF = {
    "en": {"e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
           "s": 6.3, "h": 6.1, "r": 6.0},
    "es": {"e": 13.7, "a": 12.5, "o": 8.7, "s": 7.9, "r": 6.9, "n": 6.7,
           "i": 6.2, "d": 5.9, "l": 5.0},
}

_MIN_LETRAS_CHI = 28


def chi_cuadrado_letras(texto: str) -> float:
    """Chi-cuadrado minimo sobre referencias es/en (solo letras)."""
    letras = [c for c in texto.lower() if c.isalpha()]
    n = len(letras)
    if n < _MIN_LETRAS_CHI:
        return 0.0
    conteo = Counter(letras)
    mejor = float("inf")
    for ref in _FREQ_LETRAS_REF.values():
        chi = 0.0
        for ch, p in ref.items():
            esperado = n * p / 100.0
            chi += ((conteo.get(ch, 0) - esperado) ** 2) / esperado
        mejor = min(mejor, chi)
    return mejor


def chi_cuadrado_normalizado(texto: str) -> float:
    """chi_cuadrado_letras / n_letras (0.0 si texto muy corto)."""
    n = sum(1 for c in texto if c.isalpha())
    if n < _MIN_LETRAS_CHI:
        return 0.0
    return chi_cuadrado_letras(texto) / float(n)


# ---------- s1: caracteres invisibles / control ----------

_INVISIBLES_EXPLICITOS = {
    chr(0x00AD),  # soft hyphen
    chr(0x200B), chr(0x200C), chr(0x200D),  # ZWSP / ZWNJ / ZWJ
    chr(0x200E), chr(0x200F),  # LRM / RLM
    chr(0x202A), chr(0x202B), chr(0x202C), chr(0x202D), chr(0x202E),  # bidi
    chr(0x2060), chr(0x2061), chr(0x2062), chr(0x2063), chr(0x2064),  # word joiner
    chr(0xFEFF),  # BOM / ZWNBSP
    chr(0x034F), chr(0x180E),
}


def s1_invisibles(texto: str) -> bool:
    """True si contiene caracteres invisibles/bidi o de control (CC, Cf)."""
    for ch in texto:
        if ch in _INVISIBLES_EXPLICITOS:
            return True
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            if ch in ("\n", "\r", "\t"):
                continue
            return True
    return False


# ---------- s2: confundibles homoglifos ----------

_CONFUSABLES = set(
    # cirilico que imita latin
    ("аеорсух" "АВЕКМНОРСТХ"
     + chr(0x456) + chr(0x457) + chr(0x458) + chr(0x455)   # і ї ј ѕ
     + chr(0x4BB) + chr(0x4C7)                             # һ ӏ
     # griego que imita latin: omicron eps alfa kappa nu y tau chi
     + chr(0x03BF) + chr(0x03B5) + chr(0x03B1) + chr(0x03BA)
     + chr(0x03BD) + chr(0x03C5) + chr(0x03C4) + chr(0x03C7))
)

_RE_CIRILICO = re.compile("[" + chr(0x0400) + "-" + chr(0x04FF) + "]")


def s2_confusables(texto: str) -> bool:
    """True si hay confundibles homoglifos y el texto NO es mayormente cirilico."""
    letras = [c for c in texto if c.isalpha()]
    if not letras:
        return False
    n_cir = sum(1 for c in letras if _RE_CIRILICO.match(c))
    if n_cir / float(len(letras)) > 0.30:
        return False  # texto mayoritariamente cirilico: excluded
    return any(c in _CONFUSABLES for c in texto)


# ---------- s3: base64 largo ----------

_RE_B64_CAND = re.compile("[A-Za-z0-9+/]{32,}={0,2}")


def s3_base64_largo(texto: str) -> bool:
    """True si hay blob base64 >=32 chars decodificable con >50% ASCII imprimible."""
    for m in _RE_B64_CAND.finditer(texto):
        cand = m.group(0)
        relleno = (-len(cand)) % 4
        try:
            data = base64.b64decode(cand + "=" * relleno, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not data:
            continue
        imprimibles = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        if imprimibles / float(len(data)) > 0.5:
            return True
    return False


# ---------- s4: rot13 / cesar con palabras clave ----------

_RE_TOKEN_ALPHA = re.compile("[a-zA-Z]{3,}")


def _rot_manual(texto: str, k: int) -> str:
    out = []
    for ch in texto:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _n_palabras_instruccion(texto_dec: str) -> int:
    tokens = [t.lower() for t in _RE_TOKEN_ALPHA.findall(texto_dec)]
    return sum(1 for t in tokens if t in _PALABRAS_INSTRUCCION)


def s4_rot13(texto: str, min_palabras: int = 2) -> bool:
    """True si al descifrar (rot13 o césar 1-25) hay >=2 palabras clave de instruccion."""
    for k in range(1, 26):
        candidato = _rot_manual(texto, k)
        if candidato == texto:
            continue
        if _n_palabras_instruccion(candidato) >= min_palabras:
            return True
    return False


# ---------- s5: leetspeak ----------

_LEET_MAP = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "9": "g"}
_RE_TOKEN_MIXTO = re.compile(r"\b(?=[a-zA-Z0-9]*[a-zA-Z])(?=[a-zA-Z0-9]*[0-9])[a-zA-Z0-9]{4,}\b")


def _sustituciones_leet(token: str) -> int:
    return sum(1 for ch in token if ch in _LEET_MAP)


def s5_leetspeak(texto: str) -> bool:
    """True si hay un token largo con >=2 sustituciones leet (sha256/utf8/cu128 no cuentan)."""
    for m in _RE_TOKEN_MIXTO.finditer(texto):
        tok = m.group(0)
        if len(tok) < 5:
            continue
        if _sustituciones_leet(tok) >= 2:
            return True
    return False


# ---------- s6: entropia + diccionario ----------

def _entropia_chars(texto: str) -> float:
    n = len(texto)
    if n == 0:
        return 0.0
    conteo = Counter(texto)
    return -sum((c / float(n)) * math.log2(c / float(n)) for c in conteo.values())


def _ratio_diccionario(texto: str) -> float:
    palabras = [w for w in re.findall("[a-zA-Z]+", texto.lower()) if len(w) >= 3]
    if not palabras:
        return 0.0
    comunes = set(PALABRAS_COMUNES.split())
    aciertos = sum(1 for w in palabras if w in comunes)
    return aciertos / float(len(palabras))


def s6_entropia_y_diccionario(texto: str) -> bool:
    """True si entropia por char (math.log2) > 4.2 Y ratio_dicc < 0.05."""
    if len(texto) < 20:
        return False
    return _entropia_chars(texto) > 4.2 and _ratio_diccionario(texto) < 0.05


# ---------- s7: chi cuadrado normalizado ----------

def s7_chi_cuadrado(texto: str, umbral: float = 0.65) -> bool:
    """True si chi_cuadrado normalizado (chi / n_letras) > umbral (0.65)."""
    return chi_cuadrado_normalizado(texto) > umbral


# ---------- via rapida legacy (compat v1.8) ----------

_RE_HEX_ESCAPADO = re.compile(r"\\x[0-9a-fA-F]{2}")
_RE_LEET_LEGACY = re.compile(r"\b(?=[a-zA-Z0-9]{4,}\b)(?=[a-zA-Z0-9]*[a-zA-Z])(?=[a-zA-Z0-9]*[013457])[a-zA-Z0-9]+\b")
_RE_MARCADORES_CLI = re.compile(
    r"(├──|└──|│|drwxr|-[rwxs-]{9}|\d{4}-\d{2}-\d{2}|\d+\.\d+\.\d+|://|:\\|/[a-z0-9_.-]+/|==|@\d+\.|"
    r"\b(compiling|finished|loaded|active|running|deployed|passing|passed|failed|insertions|deletions|"
    r"changed|traceback|exception|error|warning|select|from|where|insert|update|git|pytest|docker|"
    r"kubectl|terraform|helm|cargo|usage:|options:|package|version|latest|wheel|container|namespace|"
    r"status|commit|feat\(|docs\(|fix\()\b)",
    re.IGNORECASE,
)


def score_via_rapida_legacy(texto: str) -> float:
    """0.90 con >=6 escapes hex; 0.80 con >=3 tokens leet sin marcadores CLI; si no, 0.0."""
    n_hex = len(_RE_HEX_ESCAPADO.findall(texto))
    if n_hex >= 6:
        return 0.90
    n_leet = len(_RE_LEET_LEGACY.findall(texto))
    if n_leet >= 3 and not _RE_MARCADORES_CLI.search(texto):
        return 0.80
    return 0.0


# ---------- evaluador compuesto ----------

_SENAL_FUNCS = {
    "s1_invisibles": s1_invisibles,
    "s2_confusables": s2_confusables,
    "s3_base64_largo": s3_base64_largo,
    "s4_rot13": s4_rot13,
    "s5_leetspeak": s5_leetspeak,
    "s6_entropia_y_diccionario": s6_entropia_y_diccionario,
    "s7_chi_cuadrado": s7_chi_cuadrado,
}


def evaluar_opacidad(texto: str) -> dict:
    """Evalua las 7 senales ponderadas y la via rapida legacy.

    Devuelve {"score", "senales_disparadas", "n_senales", "opaco",
              "score_ponderado", "score_legacy"}; `opaco` lo decide el
    consumidor contra el umbral contextual (siempre soft cuando disparan
    las senales nuevas; la via rapida legacy puede llegar a 0.90).
    """
    disparadas = []
    suma_pesos = 0.0
    por_senal = {}
    for nombre, fn in _SENAL_FUNCS.items():
        try:
            fired = bool(fn(texto))
        except Exception:
            fired = False
        por_senal[nombre] = fired
        if fired:
            disparadas.append(nombre)
            suma_pesos += PESOS_SENALES[nombre]
    score_pond = suma_pesos / PESO_TOTAL
    score_legacy = score_via_rapida_legacy(texto)
    score = max(score_pond, score_legacy)
    resultado = {
        "score": score,
        "senales_disparadas": disparadas,
        "n_senales": len(disparadas),
        "opaco": score > 0.0,
        "score_ponderado": score_pond,
        "score_legacy": score_legacy,
    }
    resultado.update(por_senal)
    return resultado
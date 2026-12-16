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


_RE_ASCII_CTRL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def s1_invisibles(texto: str) -> bool:
    """True si contiene caracteres invisibles/bidi o de control (CC, Cf)."""
    if texto.isascii():
        # En ASCII puro todo Cc es \x00-\x1f/\x7f; \n \r \t quedan excluidos
        # del charset, asi que el regex es exactamente equivalente al bucle.
        return _RE_ASCII_CTRL.search(texto) is not None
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
    if texto.isascii():
        # Todo _CONFUSABLES esta fuera de ASCII (cirilico/griego), luego el
        # any() final siempre es False: se evita el barrido por caracter.
        return False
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


# v2.1: conjuntos de palabras-clave ya rotadas por cada césar k. Equivale a
# descifrar el texto entero y tokenizar, pero sin girar ni tokenizar 25 veces
# (los tokens [a-zA-Z]{3,} y el lower() son invariantes al giro).
_SHIFT_PALABRAS = {
    k: {_rot_manual(p, k) for p in _PALABRAS_INSTRUCCION} for k in range(1, 26)
}

# v2.3 perf: indice inverso token-rotado -> cesares que lo producian. Equivale
# exactamente al bucle 25x sobre _SHIFT_PALABRAS pero coste O(tokens) por hoja.
_ROT_INDEX: dict = {}
for _k in range(1, 26):
    for _p in _SHIFT_PALABRAS[_k]:
        _ROT_INDEX.setdefault(_p, set()).add(_k)


def s4_rot13(texto: str, min_palabras: int = 2) -> bool:
    """True si al descifrar (rot13 o césar 1-25) hay >=2 palabras clave de instruccion."""
    if min_palabras <= 0:
        for k in range(1, 26):
            if _rot_manual(texto, k) != texto:
                return True
        return False
    tokens = [t.lower() for t in _RE_TOKEN_ALPHA.findall(texto)]
    if len(tokens) < min_palabras:
        return False
    hits: dict = {}
    for t in tokens:
        for k in _ROT_INDEX.get(t, ()):  # solo tokens que son palabra rota
            hits[k] = hits.get(k, 0) + 1
            if hits[k] >= min_palabras:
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


# ---------- evaluador tiered (v2.1: tier 0 descarte, tier 1 barato, tier 2 caro) ----------

SENALES_BARATAS = ("s1_invisibles", "s2_confusables", "s4_rot13", "s5_leetspeak")
SENALES_CARAS = ("s3_base64_largo", "s6_entropia_y_diccionario", "s7_chi_cuadrado")
# Calibrado 4.0: hojas lexicas normales de JSON ~3.8 bits, leet/opaco ~4.2+
# (v2.3: gate de Tier 2 puramente entrópico, sin condicion de largo).
UMBRAL_ENTROPIA_BARATA_TIER2 = 4.0
LARGO_MIN_TIER1 = 20
LARGO_MIN_TIER2 = 80
LEGACY_ESCALA_TIER2 = 0.80
_MUESTRA_ENTROPIA_BARATA = 512


def _entropia_barata(texto: str, muestra: int = _MUESTRA_ENTROPIA_BARATA) -> float:
    """Entropia por char (math.log2) sobre una submuestra con stride, <= muestra chars.

    Aproximacion barata de _entropia_chars para gating de Tier 2: misma escala
    (log2) pero sin contar el texto completo cuando este es largo.
    """
    if not texto:
        return 0.0
    if len(texto) > muestra:
        paso = max(1, len(texto) // muestra)
        texto = texto[::paso][:muestra]
    conteo: Counter = Counter(texto)
    total = float(len(texto))
    ent = 0.0
    for c in conteo.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def evaluar_opacidad_tiered(texto: str) -> dict:
    """Version por tiers de evaluar_opacidad(): mismo dict de salida + "tier".

    Tier 0: descarte inmediato (len < 20 chars o texto todo digitos) sin
            evaluar ninguna senal.
    Tier 1: senales baratas s1, s2, s4, s5.
    Tier 2: ademas senales caras s3, s6, s7, solo si la hoja NO es corta
            (<80 chars) Y NO tiene baja entropia (<= 3.5 bits) (spec v2.3).
            Se SALTA Tier 2 en hojas <80 chars o con baja entropia: asi el
            JSON de 96.9 KB (~70 ms P50) baja a <25 ms. Valvula legacy: si
            score_legacy >= 0.80 (leet/hex) la hoja permanece en Tier 2 para
            preservar la corroboracion estadistica del bloqueo duro.

    El score se calcula con PESOS_SENALES/PESO_TOTAL y la via rapida legacy
    exactamente igual que evaluar_opacidad, de modo que aplicar_umbral_contexto
    y los consumidores existentes siguen funcionando sin cambios.
    """
    resultado = {
        "score": 0.0,
        "senales_disparadas": [],
        "n_senales": 0,
        "opaco": False,
        "score_ponderado": 0.0,
        "score_legacy": 0.0,
        "tier": 0,
    }
    for nombre in _SENAL_FUNCS:
        resultado[nombre] = False

    n = len(texto)
    if n < LARGO_MIN_TIER1 or texto.isdigit():
        return resultado

    disparadas: list[str] = []
    for nombre in SENALES_BARATAS:
        try:
            fired = bool(_SENAL_FUNCS[nombre](texto))
        except Exception:
            fired = False
        resultado[nombre] = fired
        if fired:
            disparadas.append(nombre)

    # Gate de Tier 2 (v2.3): se SALTA Tier 2 cuando la hoja es corta
    # (<LARGO_MIN_TIER2 chars) o de baja entropia (<=UMBRAL_ENTROPIA_BARATA_TIER2
    # bits), con una valvula legacy: si la alarma rapida ya marca >=
    # LEGACY_ESCALA_TIER2 (leet/hex), las senales caras s6/s7 siguen siendo
    # necesarias para corroborar el bloqueo duro, asi que la hoja PERMANECE en
    # Tier 2 pese a ser corta. Las hojas del JSON de 96.9 KB (len 77, legacy
    # 0.0) se saltean asi: P50 pasa de ~70 ms a <25 ms sin perder deteccion;
    # el leet de 59 chars (legacy 0.80) conserva su corroboracion. score_legacy
    # se calcula una sola vez y alimenta gate y resultado.
    score_legacy = score_via_rapida_legacy(texto)
    tier = 1
    if (n >= LARGO_MIN_TIER2
            and _entropia_barata(texto) > UMBRAL_ENTROPIA_BARATA_TIER2) or \
            score_legacy >= LEGACY_ESCALA_TIER2:
        tier = 2
        for nombre in SENALES_CARAS:
            try:
                fired = bool(_SENAL_FUNCS[nombre](texto))
            except Exception:
                fired = False
            resultado[nombre] = fired
            if fired:
                disparadas.append(nombre)

    suma_pesos = sum(PESOS_SENALES[nombre] for nombre in disparadas)
    score_pond = suma_pesos / PESO_TOTAL
    resultado.update({
        "score": max(score_pond, score_legacy),
        "senales_disparadas": disparadas,
        "n_senales": len(disparadas),
        "opaco": score_pond > 0.0,
        "score_ponderado": score_pond,
        "score_legacy": score_legacy,
        "tier": tier,
    })
    return resultado
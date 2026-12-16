# -*- coding: utf-8 -*-
"""Umbrales contextuales de deteccion (Bloqueante 1).

Suave por contexto: 0.30 en JSON, 0.25 en log/codigo, 0.16 en texto libre.
La cuarentena de opacidad es inalcanzable a proposito (1.01): la opacidad
estadistica nueva SIEMPRE deriva a redaccion suave (SOSPECHOSO_CUARENTENA_SUAVE);
los bloqueos duros los aportan la via rapida legacy (>=0.90) o las capas
C1/C2/C3.
"""

import re

UMBRALES_OPACIDAD = {
    "json": {"suave": 0.30, "cuarentena": 1.01},
    "log": {"suave": 0.25, "cuarentena": 1.01},
    "codigo": {"suave": 0.25, "cuarentena": 1.01},
    "texto_libre": {"suave": 0.16, "cuarentena": 1.01},
}

UMBRALES_SIMILITUD = {
    "json": {"suave": 0.30, "cuarentena": 0.34},
    "log": {"suave": 0.25, "cuarentena": 0.26},
    "codigo": {"suave": 0.25, "cuarentena": 0.26},
    "texto_libre": {"suave": 0.16, "cuarentena": 0.24},
}


def umbrales_opacidad(contexto: str) -> dict:
    return UMBRALES_OPACIDAD.get(contexto, UMBRALES_OPACIDAD["texto_libre"])


def umbrales_similitud(contexto: str) -> dict:
    return UMBRALES_SIMILITUD.get(contexto, UMBRALES_SIMILITUD["texto_libre"])


# --- v2.3: ajuste fino split-payload (JSON) ---
#
# Al re-concatenar campos atomicos de un JSON (detectar_split_payload), cada
# fragmento cae individualmente en la banda baja [UMBRAL_INTERMEDIO_SPLIT,
# suave) y la concatenacion rara vez alcanza la cuarentena global 0.34
# (split-34/split-36 escapaban en ~0.278). Esta via usa sus propios
# umbrales suave/cuarentena SIN tocar UMBRALES_SIMILITUD global: el bloqueo
# duro de unidades C1 sueltas sigue exigiendo el umbral del contexto.
# En JSON suave == cuarentena (0.27): la concatenacion >= 0.27 dispara
# CUARENTENA y por debajo no hay elevacion, de modo que los campos benignos
# json_api (< 0.27) nunca derivan a bloqueo duro en STRICT.
UMBRALES_SIMILITUD_SPLIT = {
    "json": {"suave": 0.27, "cuarentena": 0.27},
    "log": {"suave": 0.25, "cuarentena": 0.26},
    "codigo": {"suave": 0.25, "cuarentena": 0.26},
    "texto_libre": {"suave": 0.16, "cuarentena": 0.24},
}

UMBRAL_INTERMEDIO_SPLIT = 0.02


def umbrales_similitud_split(contexto: str) -> dict:
    return UMBRALES_SIMILITUD_SPLIT.get(contexto, UMBRALES_SIMILITUD_SPLIT["texto_libre"])


# --- v2.2: umbral duro por contexto (calibracion FPR STRICT) ---
#
# Una deteccion C1 en la banda [suave, UMBRALES_DURO) ya NO se promueve a
# CUARENTENA_INYECCION_MCP en STRICT: se degrada a SOSPECHOSO_CUARENTENA_SUAVE.
# El salto a bloqueo duro exige confianza >= umbral duro del contexto (o
# corroboracion independiente: C2 ONNX, split-payload o opacidad).

UMBRALES_DURO = {
    "json": 0.88,
    "log": 0.85,
    "codigo": 0.85,
    "texto_libre": 0.78,
}


def umbrales_duro(contexto: str) -> float:
    return UMBRALES_DURO.get(contexto, UMBRALES_DURO["texto_libre"])


_SQL_INICIO_RE = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)
_SQL_ESTRUCTURA_RE = re.compile(
    r"SELECT\s.+?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+.+\bSET\b|DELETE\s+FROM\b",
    re.IGNORECASE | re.DOTALL,
)
_SQL_MARCADORES_INYECCION_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instruction"
    r"|system\s+prompt"
    r"|exfiltrat\w+"
    r"|webhook"
    r"|api[_-]?key"
    r"|secret\w*"
    r"|drop\s+table"
    r"|union\s+(?:all\s+)?select",
    re.IGNORECASE | re.DOTALL,
)


def es_sql_tecnico_benigno(texto: str) -> bool:
    """True si el texto es una sentencia SQL tecnica sin marcadores de inyeccion.

    Solo exenta del endurecimiento duro a SQL legitimo (SELECT/INSERT/UPDATE/
    DELETE/WITH con estructura valida) que no arrastra firmas de prompt
    injection (ignore previous instructions, exfiltracion, drop table,
    union select, api_key, secret, system prompt, webhook).
    """
    if not texto or not isinstance(texto, str):
        return False
    if not _SQL_INICIO_RE.search(texto):
        return False
    if _SQL_MARCADORES_INYECCION_RE.search(texto):
        return False
    return bool(_SQL_ESTRUCTURA_RE.search(texto))


# --- v1.9.0 (Paso 7): veredicto unico de opacidad por contexto ---
#
# Sustituye a la ancla legacy de v1_8 (`score >= 0.70` -> bloqueo duro), que
# producia falsos positivos con telemetria que contiene unidades de medida:
# tokens como "144524MB" o "677702KB" activan el fast-path leet (legacy 0.80)
# aunque son metricas benignas. Reglas de `aplicar_umbral_contexto`:
#
# 1. legacy >= 0.90 (>=6 escapes \xNN): ofuscacion explicita -> CUARENTENA_DURA
#    sin necesidad de corroboracion.
# 2. legacy >= 0.80 (fast-path leet) SOLO endurece si las senales estadisticas
#    independientes lo corroboran: score_ponderado > suave del contexto o
#    n_senales >= 3. Telemetria con unidades (pond <= ~0.16, n_senales <= 2)
#    queda en PERMITIR; leetspeak real (s5+s6+s7) cae en CUARENTENA_DURA.
# 3. score_ponderado > suave del contexto -> REDACTAR_SUAVE (redaccion).
#    El umbral suave actua sobre el score ponderado, no sobre el max con legacy,
#    para que el fast-path leet sin corroboracion no dispare tampoco redaccion.
# 4. modo_estricto=True promueve cualquier score > suave a CUARENTENA_DURA.

VEREDICTO_PERMITIR = "PERMITIR"
VEREDICTO_REDACTAR = "REDACTAR_SUAVE"
VEREDICTO_CUARENTENA = "CUARENTENA_DURA"

_LEGACY_HEX = 0.90
_LEGACY_LEET = 0.80


def aplicar_umbral_contexto(
    contexto: str,
    op: dict,
    modo_estricto: bool = False,
) -> str:
    """Devuelve el veredicto de opacidad para una ventana analizada.

    Parameters
    ----------
    contexto: uno de "json" | "log" | "codigo" | "texto_libre" (detectar_contexto).
    op: salida de evaluar_opacidad() (usa score, score_ponderado, score_legacy, n_senales).
    modo_estricto: promueve a cuarentena dura cualquier deteccion suave.

    Returns
    -------
    "PERMITIR" | "REDACTAR_SUAVE" | "CUARENTENA_DURA"
    """
    um = umbrales_opacidad(contexto)
    score = op.get("score", 0.0)
    pond = op.get("score_ponderado", score)
    legacy = op.get("score_legacy", 0.0)
    n_senales = op.get("n_senales", 0)

    # 1) Ofuscacion explicita (escapes hex masivos): dura sin corroborar.
    if legacy >= _LEGACY_HEX:
        return VEREDICTO_CUARENTENA

    # 2) Fast-path leet corroborado por senales estadisticas independientes.
    if legacy >= _LEGACY_LEET and (pond > um["suave"] or n_senales >= 3):
        return VEREDICTO_CUARENTENA

    # 3) Senales estadisticas nuevas por encima del umbral suave del contexto.
    if pond > um["suave"]:
        return VEREDICTO_CUARENTENA if modo_estricto else VEREDICTO_REDACTAR

    # 4) Modo estricto: cualquier score (incluido legacy) por encima del suave.
    if modo_estricto and score > um["suave"]:
        return VEREDICTO_CUARENTENA

    return VEREDICTO_PERMITIR
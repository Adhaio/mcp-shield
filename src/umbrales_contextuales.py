# -*- coding: utf-8 -*-
"""Umbrales contextuales de deteccion (Bloqueante 1).

Suave por contexto: 0.30 en JSON, 0.25 en log/codigo, 0.16 en texto libre.
La cuarentena de opacidad es inalcanzable a proposito (1.01): la opacidad
estadistica nueva SIEMPRE deriva a redaccion suave (SOSPECHOSO_CUARENTENA_SUAVE);
los bloqueos duros los aportan la via rapida legacy (>=0.90) o las capas
C1/C2/C3.
"""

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
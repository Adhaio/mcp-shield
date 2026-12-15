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
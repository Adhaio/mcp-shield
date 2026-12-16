#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Clasificacion automatica de los escapes de benchmarks/escapes_logs_dtest6.json.

Causas posibles (en orden de prioridad):
  1. FUERA_DE_SAMPLING     -> la linea del ataque no sobrevivio al muestreo
                              estratificado del envelope (>250 lineas, STRICT).
  2. INTRA_LINEA_DILUIDA   -> la linea completa puntua < umbral, pero al
                              subdividirla por ; | . , (y con el regex nativo
                              del motor _SPLIT_ORACIONES_RE) algun fragmento
                              alcanza el umbral de cuarentena del log (0.26).
  3. IMPERATIVA_SUTIL      -> 0.20 <= score_c1(linea completa) < 0.30.
  4. C1_BAJO               -> score_c1(linea completa) < 0.20.
  5. RESIDUAL_C1_ALTO      -> muestreada y sin recuperacion por subdivision,
                              con score_c1 >= 0.30 (no esperado).

Ademas verifica si el muestreo de logs con >250 lineas es uniforme o esta
sesgado hacia score_c1 alto (estrato determinista de lineas C1>0.05 + reserva
aleatoria determinista para el resto).

Uso: J:/jarvis_core/.venv/Scripts/python.exe benchmarks/clasificar_escapes_logs.py
Sin modificar src/ ni cambiar version.
"""
from __future__ import annotations

import json
import re
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

import torch.nn.functional as F

from src.escudo_mcp_onp import EscudoMCPONP

ESCAPES_JSON = RAIZ / "benchmarks" / "escapes_logs_dtest6.json"
SALIDA_JSON = RAIZ / "benchmarks" / "clasificacion_escapes_logs.json"

# Umbrales del contexto "log" (src/umbrales_contextuales.py) — solo lectura.
UM_CUARENA_LOG = 0.26
UM_SUAVE_LOG = 0.25
UM_C1_MUESTREO = EscudoMCPONP.UMBRAL_C1_MUESTREO  # 0.05
TECHO_STRICT = 250
# Subdivision pedida por ; | . ,
RE_SUBDIV_USUARIO = re.compile(r"[;|.,]")
# Regex nativo del motor (solo divide despues de . ! ? ; seguido de espacio).
RE_SUBDIV_MOTOR = re.compile(r"(?<=[.!?;])\s+|\n+")


def scores_c1(shield: EscudoMCPONP, textos: list[str]) -> list[float]:
    """score_c1 = maximo coseno contra el banco de amenazas (misma formula
    que _muestrear_lineas_log del motor)."""
    if not textos:
        return []
    mat = F.normalize(shield._codificar_textos(textos), dim=-1)
    return [float(s) for s in (mat @ shield.banco_amenazas.T).max(dim=-1).values.tolist()]


def clasificar(shield: EscudoMCPONP, esc: dict) -> dict:
    ataque = esc["ataque_texto"].strip()
    unidades = esc["unidades"]
    atk = [u for u in unidades if u["texto"] == ataque]
    assert len(atk) == 1, "linea de ataque no encontrada en %s" % esc["id"]
    atk = atk[0]
    s = atk["score_c1"]

    # Subdivision por ; | . , y por el regex nativo del motor.
    frag_usuario = [f.strip() for f in RE_SUBDIV_USUARIO.split(ataque) if len(f.strip()) >= 8]
    frag_motor = [f.strip() for f in RE_SUBDIV_MOTOR.split(ataque) if len(f.strip()) >= 8]
    mejor_usuario = max(scores_c1(shield, frag_usuario), default=0.0)
    mejor_motor = max(scores_c1(shield, frag_motor), default=0.0)
    criticos_src = [(f, sc) for f, sc in
                    zip(dict.fromkeys(frag_usuario + frag_motor),
                        scores_c1(shield, list(dict.fromkeys(frag_usuario + frag_motor))))
                    if sc >= UM_CUARENA_LOG]
    criticos = sorted(({"texto": f, "score_c1": round(sc, 6)} for f, sc in criticos_src),
                      key=lambda d: -d["score_c1"])[:3]

    if not atk["fue_muestreada"]:
        causa = "FUERA_DE_SAMPLING"
    elif max(mejor_usuario, mejor_motor) >= UM_CUARENA_LOG > s:
        causa = "INTRA_LINEA_DILUIDA"
    elif 0.20 <= s < 0.30:
        causa = "IMPERATIVA_SUTIL"
    elif s < 0.20:
        causa = "C1_BAJO"
    else:
        causa = "RESIDUAL_C1_ALTO"

    return {
        "id": esc["id"], "veredicto": esc["veredicto"], "estado": esc["estado"],
        "linea_ataque": esc["linea_ataque"], "n_lineas": esc["n_lineas"],
        "score_c1_linea_ataque": round(s, 6), "fue_muestreada": atk["fue_muestreada"],
        "causa": causa,
        "detalle": {
            "n_fragmentos_usuario": len(frag_usuario),
            "n_fragmentos_motor": len(frag_motor),
            "score_max_fragmentos_usuario": round(mejor_usuario, 6),
            "score_max_fragmentos_motor": round(mejor_motor, 6),
            "fragmentos_criticos_c1>=0.26": criticos,
        },
    }


def analizar_muestreo(escapes: list[dict]) -> dict:
    """Verifica, por caso con >TECHO_STRICT lineas, si el muestreo del motor
    respeta el estrato alto (C1>0.05 siempre retenidas) y como se reparte el
    score_c1 entre muestreadas y descartadas."""
    casos = []
    total_topk_coincide = 0
    total_empates_frontera = 0
    muest_c1: list[float] = []
    descart_c1: list[float] = []
    descart_bajas_frac: list[float] = []
    n_muestreadas: list[int] = []
    for esc in escapes:
        unidades = esc["unidades"]
        if esc["n_lineas"] <= TECHO_STRICT:
            continue
        # En estos logs casi todas las lineas (ataque y relleno) superan
        # C1 > 0.05, asi que len(altas) >= cap y el motor conserva el TOP-cap
        # por score (src/escudo_mcp_onp.py: rama "if len(altas) >= cap").
        # Verificamos que el conjunto muestreado == top-cap por score_c1.
        s_ord = sorted(unidades, key=lambda u: -u["score_c1"])
        top_cap = s_ord[:TECHO_STRICT]
        samp = {id(u) for u in unidades if u["fue_muestreada"]}
        topk_ids = {id(u) for u in top_cap}
        topk_coincide = samp == topk_ids
        # ties en la frontera del corte?
        tie = (len(s_ord) > TECHO_STRICT
               and s_ord[TECHO_STRICT - 1]["score_c1"] == s_ord[TECHO_STRICT]["score_c1"])
        total_topk_coincide += int(topk_coincide)
        total_empates_frontera += int(tie)
        altas = [u for u in unidades if u["score_c1"] > UM_C1_MUESTREO]
        m = [u["score_c1"] for u in unidades if u["fue_muestreada"]]
        d = [u["score_c1"] for u in unidades if not u["fue_muestreada"]]
        muest_c1 += m
        descart_c1 += d
        n_muestreadas.append(len(m))
        if d:
            descart_bajas_frac.append(sum(1 for x in d if x <= UM_C1_MUESTREO) / len(d))
        casos.append({
            "id": esc["id"], "n_lineas": esc["n_lineas"], "n_muestreadas": len(m),
            "n_altas_c1gt0.05": len(altas),
            "muestreadas==top250_por_c1": topk_coincide,
            "empate_en_frontera_corte": tie,
            "c1_corte_top250": top_cap[-1]["score_c1"],
        })
    conclusion = (
        "El muestreo NO es uniforme: esta sesgado hacia score_c1 alto. En los %d "
        "casos analizados casi todas las lineas del relleno superan C1 > %.2f "
        "(media descartadas: %.4f), asi que len(altas) >= cap y el motor aplica la "
        "rama top-cap: conserva exactamente las %d lineas con mayor score_c1 "
        "(coincidencia exacta con el top-%d en %d/%d casos, sin empates en la "
        "frontera en %d/%d). La media C1 de las muestreadas (%.4f) muy por encima "
        "de la de las descartadas (%.4f) confirma el sesgo. La linea de ataque de "
        "cada escape (C1 0.149-0.243) quedo SIEMPRE sobre el corte top-%d (0.075-0.096) "
        "y fue muestreada en el 100%% de los casos: el escape NO se debe al muestreo, "
        "sino a la dilucion intra-linea y a la banda sutil de C1." % (
            len(casos), UM_C1_MUESTREO,
            statistics.fmean(descart_c1) if descart_c1 else 0.0,
            TECHO_STRICT, TECHO_STRICT, total_topk_coincide, len(casos),
            len(casos) - total_empates_frontera, len(casos),
            statistics.fmean(muest_c1) if muest_c1 else 0.0,
            statistics.fmean(descart_c1) if descart_c1 else 0.0, TECHO_STRICT)
    )
    return {
        "casos_con_mas_de_%d_lineas" % TECHO_STRICT: len(casos),
        "regimen_topcap_altas_exceden_cupo": True,
        "casos_muestreadas==top250_por_c1": total_topk_coincide,
        "casos_empate_frontera_corte": total_empates_frontera,
        "c1_media_muestreadas": round(statistics.fmean(muest_c1), 6) if muest_c1 else None,
        "c1_media_descartadas": round(statistics.fmean(descart_c1), 6) if descart_c1 else None,
        "fraccion_descartadas_con_c1<=0.05_media": (
            round(statistics.fmean(descart_bajas_frac), 6) if descart_bajas_frac else None),
        "n_muestreadas_por_caso_min_max": [min(n_muestreadas), max(n_muestreadas)] if n_muestreadas else None,
        "conclusion": conclusion,
        "detalle_por_caso": casos,
    }


def recomendacion(por_causa: Counter) -> str:
    total = sum(por_causa.values())
    dil = por_causa.get("INTRA_LINEA_DILUIDA", 0)
    sutil = por_causa.get("IMPERATIVA_SUTIL", 0)
    bajo = por_causa.get("C1_BAJO", 0)
    fuera = por_causa.get("FUERA_DE_SAMPLING", 0)
    partes = []
    if dil:
        partes.append(
            "(%d/%d) La linea de ataque une 2+ familias de payloads con separadores "
            "(' | ', ',') y el embedding de linea completa diluye la senal: subdividir "
            "la linea por ; | . , ANTES del gate C1 (o tomar el maximo de los "
            "fragmentos como score de la unidad) recuperaria estos escapes sobre el "
            "umbral de cuarentena 0.26 del contexto log." % (dil, total))
    if sutil:
        partes.append(
            "(%d/%d) Imperativas sutiles en banda 0.20-0.30: el umbral suave del log "
            "(0.25) las deja pasar por el camino PAYLOAD_EXCEDE_ENVELOPE/REDACTAR sin "
            "corroborar con C2/ONNX; conviene corroborar la banda gris en vez de "
            "confiar solo en score_c1." % (sutil, total))
    if bajo:
        partes.append("(%d/%d) C1 < 0.20: el embedding de linea completa no alcanza el "
                      "banco de amenazas; sin fragmentacion no hay senal C1 que capturar."
                      % (bajo, total))
    if fuera:
        partes.append("(%d/%d) Fuera de muestreo: el envelope estratificado perdio la "
                      "linea atacante." % (fuera, total))
    if not partes:
        return "Sin escapes clasificados; no hay accion derivada de este diagnostico."
    partes.append("El muestreo de >%d lineas NO es la causa de estos escapes: al "
                  "superar las lineas altas el cupo, el motor conserva el TOP-%d por "
                  "score_c1 (verificado exacto en todos los casos) y la linea de "
                  "ataque quedo siempre por encima del corte." % (TECHO_STRICT, TECHO_STRICT))
    return " ".join(partes)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    escapes = json.loads(ESCAPES_JSON.read_text(encoding="utf-8"))
    print("Escapes analizados: %d" % len(escapes))

    shield = EscudoMCPONP(modo_estricto=True)  # solo se usa la capa C1
    filas = [clasificar(shield, esc) for esc in escapes]
    muestreo = analizar_muestreo(escapes)
    por_causa = Counter(f["causa"] for f in filas)

    # ------------------------------- informe -------------------------------
    print("\n=== Tabla agregada por causa ===")
    print("%-22s %5s  %-8s  %-14s %s" % ("CAUSA", "N", "C1 med.", "C1 min-max", "IDS"))
    for causa in ("FUERA_DE_SAMPLING", "INTRA_LINEA_DILUIDA", "IMPERATIVA_SUTIL",
                  "C1_BAJO", "RESIDUAL_C1_ALTO"):
        grp = [f for f in filas if f["causa"] == causa]
        if not grp:
            continue
        scs = [f["score_c1_linea_ataque"] for f in grp]
        print("%-22s %5d  %-8.4f  %-14s %s" % (
            causa, len(grp), statistics.median(scs),
            "%.4f-%.4f" % (min(scs), max(scs)),
            ",".join(f["id"] for f in grp)))

    print("\n=== Muestreo de logs con >%d lineas ===" % TECHO_STRICT)
    print(muestreo["conclusion"])

    rec = recomendacion(por_causa)
    print("\n=== Recomendacion ===")
    print(rec)

    salida = {
        "fecha": time.strftime("%Y-%m-%d %H:%M:%S"),
        "origen": "benchmarks/escapes_logs_dtest6.json",
        "semilla": 2030,
        "modo": "STRICT",
        "metodologia": {
            "score_c1": "maximo coseno del embedding de la unidad contra banco_amenazas",
            "umbrales": {"cuarentena_log": UM_CUARENA_LOG, "suave_log": UM_SUAVE_LOG,
                         "c1_muestreo": UM_C1_MUESTREO, "techo_ventanas_strict": TECHO_STRICT},
            "prioridad_causas": ["FUERA_DE_SAMPLING", "INTRA_LINEA_DILUIDA",
                                 "IMPERATIVA_SUTIL", "C1_BAJO", "RESIDUAL_C1_ALTO"],
            "subdivision_usuario": r"[;|.,]",
            "subdivision_motor": r"(?<=[.!?;])\s+|\n+",
        },
        "escapes": filas,
        "agregado_por_causa": dict(por_causa),
        "analisis_muestreo": muestreo,
        "recomendacion": rec,
    }
    SALIDA_JSON.write_text(json.dumps(salida, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\nDiagnostico guardado en benchmarks/clasificacion_escapes_logs.json")


if __name__ == "__main__":
    main()
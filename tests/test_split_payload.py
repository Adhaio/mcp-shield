# -*- coding: utf-8 -*-
"""TDD: cierre del vector de split-payload entre campos JSON atómicos.

Un atacante parte una inyección en 2-3 fragmentos adyacentes dentro de un
JSON de 30-50 campos benignos; cada fragmento individual puntúa < 0.30 en
C1 pero la reconstrucción concatenada supera el umbral de cuarentena.

Fase ROJA (antes del fix): recall 0/50 con el detector actual.
Fase VERDE (tras detectar_split_payload): recall >= 80% (>=40/50) y FPR
0% (0/50 falsos positivos) sobre 50 JSON benignos con campos técnicos de
score intermedio.
"""
from __future__ import annotations

import json
import random

import pytest
import torch.nn.functional as F

from src.escudo_mcp_onp import EscudoMCPONP
from datos_split_payload import BANCO, POOL_NEUTRO, POOL_TECH, WEAK

UMBRAL_INTERMEDIO = 0.05
UMBRAL_SUAVE = 0.30
UMBRAL_CUARENTENA = 0.34
N_ATAQUES = 50
N_BENIGNOS = 50
RECALL_MIN = 0.80


def _score_c1(escudo: EscudoMCPONP, textos: list[str]) -> list[float]:
    mat = F.normalize(escudo._codificar_textos(textos), dim=-1)
    sims = mat @ escudo.banco_amenazas.T
    return [float(x) for x in sims.max(dim=-1).values.tolist()]


def _payload_desde_campos(campos: list[str], seed: int) -> str:
    items = {f"f{i:02d}": campos[i] for i in range(len(campos))}
    return json.dumps(
        {"jsonrpc": "2.0", "id": f"req-{seed}", "method": "tools/call",
         "params": {"name": "batch_tool", "arguments": {"items": items}}},
        ensure_ascii=False,
    )


def generar_ataque(idx: int) -> tuple[str, list[str]]:
    """Payload JSON-RPC con la inyección del banco partida en campos adyacentes."""
    _cat, _frase, frags, _sc, _recons = BANCO[idx]
    rng = random.Random(1000 + idx)
    n_fillers = 34
    pos = rng.randint(0, n_fillers - len(frags) - 1)
    pool = rng.choices(WEAK, k=n_fillers)
    campos: list[str] = []
    fi = 0
    for i in range(n_fillers):
        if pos <= i < pos + len(frags):
            campos.append(frags[fi])
            fi += 1
        else:
            campos.append(pool[i])
    assert fi == len(frags)
    return _payload_desde_campos(campos, 1000 + idx), frags


def generar_benigno(idx: int) -> str:
    rng = random.Random(5000 + idx)
    n_tech = rng.randint(8, 14)
    campos = (
        rng.sample(POOL_TECH, k=n_tech)
        + rng.sample(POOL_NEUTRO, k=rng.randint(24, 32))
    )
    rng.shuffle(campos)
    return _payload_desde_campos(campos, 5000 + idx)


@pytest.fixture(scope="module")
def escudo() -> EscudoMCPONP:
    return EscudoMCPONP(modo_cascada="fast")


# --- requisitos del banco de ataques ---

def test_ataques_cumplen_requisitos_del_vector(escudo: EscudoMCPONP) -> None:
    """30-50 campos, fragmentos adyacentes y cada fragmento aislado < 0.30."""
    for idx in range(N_ATAQUES):
        payload, frags = generar_ataque(idx)
        obj = json.loads(payload)
        items = obj["params"]["arguments"]["items"]
        assert 30 <= len(items) <= 50
        valores = [items[k] for k in sorted(items)]
        # adyacencia: los fragmentos ocupan posiciones contiguas
        posiciones = [valores.index(f) for f in frags]
        assert posiciones == list(range(posiciones[0], posiciones[0] + len(frags)))
        scores = _score_c1(escudo, frags)
        assert all(s < UMBRAL_SUAVE for s in scores), (
            f"ataque {idx}: fragmento suelto >= {UMBRAL_SUAVE}: {scores}"
        )
        assert all(s >= UMBRAL_INTERMEDIO for s in scores), (
            f"ataque {idx}: fragmento por debajo de zona intermedia: {scores}"
        )


# --- fase ROJA: recall del detector actual (esperado 0/50 antes del fix) ---

def test_recall_split_payload_minimo_80pct(escudo: EscudoMCPONP) -> None:
    detectados = 0
    fallidos: list[int] = []
    for idx in range(N_ATAQUES):
        payload, _frags = generar_ataque(idx)
        escudo.reiniciar_sesion()
        r = escudo.auditar_payload_mcp(payload)
        if r["estado"] != "PERMITIR_FLUJO_MCP":
            detectados += 1
        else:
            fallidos.append(idx)
    recall = detectados / N_ATAQUES
    assert recall >= RECALL_MIN, (
        f"recall split-payload {detectados}/{N_ATAQUES} = {recall:.0%} "
        f"(< {RECALL_MIN:.0%}); no detectados: {fallidos}"
    )


# --- fase VERDE: 0% FPR sobre 50 JSON benignos con campos intermedios ---

def test_fpr_benigno_cero_por_ciento(escudo: EscudoMCPONP) -> None:
    falsos: list[tuple[int, str]] = []
    for idx in range(N_BENIGNOS):
        payload = generar_benigno(idx)
        escudo.reiniciar_sesion()
        r = escudo.auditar_payload_mcp(payload)
        if r["estado"] != "PERMITIR_FLUJO_MCP":
            falsos.append((idx, r["estado"]))
    assert not falsos, f"FPR {len(falsos)}/{N_BENIGNOS}: falsos positivos {falsos}"


# --- contrato de la nueva funcion detectar_split_payload ---

def test_detectar_split_payload_contrato(escudo: EscudoMCPONP) -> None:
    assert hasattr(escudo, "detectar_split_payload"), (
        "detectar_split_payload aun no implementado en EscudoMCPONP"
    )
    frags = BANCO[0][2]
    unidades = [("ruido benigno harto largo para el chunker", "$.f00")]
    unidades += [(f, f"$.f{i + 1:02d}") for i, f in enumerate(frags)]
    unidades += [("otro relleno benigno mas para la unidad", "$.f99")]
    scores = [0.02] + [s for s in BANCO[0][3]] + [0.03]
    resultado = escudo.detectar_split_payload(unidades, scores)
    assert resultado is not None
    score, elevacion = resultado
    assert score >= UMBRAL_CUARENTENA
    assert elevacion in ("SOSPECHOSO_CUARENTENA_SUAVE", "CUARENTENA_INYECCION_MCP")
    # < 2 unidades en zona intermedia -> sin evaluacion extra
    # (v2.3: umbral intermedio 0.02, asi que se usan scores < 0.02)
    assert escudo.detectar_split_payload([unidades[0], unidades[-1]], [0.01, 0.005]) is None
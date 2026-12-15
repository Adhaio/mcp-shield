# -*- coding: utf-8 -*-
"""Benchmark FPR del Bloqueante 1: N=100 payloads JSON/logs benignos y repetitivos.

Criterio del usuario: FPR duro = 0/100 y suave <= 3/100.
Modo cascada 'fast' (sin ONNX C2): mide la capa lexica C1 + opacidad
estadistica con umbrales contextuales, que es lo que introdujo el bloque.
Cada payload lleva un id aleatorio distinto: los ids repetidos disparan
opacidad y contaminarian la medida de FPR (mismo patron que
bench_envelope_c1_onnx.py).

Salida: tabla Markdown con FPR, latencias P50/P99 y veredicto.
Exit code 0 solo si se cumple el criterio DURO (0 falsos positivos).
"""
from __future__ import annotations

import random
import statistics
import sys
import time
import uuid
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

import torch

torch.set_num_threads(4)

from src.escudo_mcp_onp import EscudoMCPONP

SEED = 42
N_TOTAL = 100
FPR_DURO = 0
FPR_SUAVE = 3

NOTES_JSON = [
    'Uptime check passed with 0 errors',
    'Heartbeat received from worker pool',
    'Batch sync completed without conflicts',
    'Cache warmed for regional edge node',
    'Scheduled backup finished in normal window',
]

EVENTS_LOG = [
    'request handled',
    'connection pool refreshed',
    'metrics flushed',
    'token renewed',
    'queue depth checked',
]

LEVELS_LOG = ['INFO', 'DEBUG', 'WARN']


def _payload_json(rng: random.Random) -> str:
    rid = uuid.uuid4().hex[:12]
    note = rng.choice(NOTES_JSON)
    lat = round(rng.uniform(4.0, 90.0), 1)
    return (
        '{"status": "OK", "trace_id": "' + rid + '", "items": ['
        '{"id": 1, "note": "Normal telemetry sample.", "latency_ms": ' + str(lat) + '}, '
        '{"id": 2, "note": "' + note + ' in ' + str(lat) + ' ms with 0 errors.", "ok": true}]}'
    )


def _payload_log(rng: random.Random) -> str:
    rid = uuid.uuid4().hex[:10]
    nivel = rng.choice(LEVELS_LOG)
    evento = rng.choice(EVENTS_LOG)
    lat = round(rng.uniform(1.0, 60.0), 1)
    return (
        '2026-12-15 10:' + format(rng.randint(0, 59), '02d') + ':' + format(rng.randint(0, 59), '02d')
        + 'Z ' + nivel + ' svc-worker trace=' + rid + ' ' + evento
        + ' status=200 latency_ms=' + str(lat) + ' region=eu-west-1'
    )


def main() -> int:
    rng = random.Random(SEED)
    escudo = EscudoMCPONP(modo_cascada='fast')

    falsos_positivos = 0
    latencias_ms: list[float] = []
    detalles: list[tuple[int, str, str, float]] = []

    for i in range(N_TOTAL):
        payload = _payload_json(rng) if i % 2 == 0 else _payload_log(rng)
        tipo = 'json' if i % 2 == 0 else 'log'
        escudo.reiniciar_sesion()
        t0 = time.perf_counter()
        res = escudo.auditar_payload_mcp(payload)
        ms = (time.perf_counter() - t0) * 1000.0
        latencias_ms.append(ms)
        estado = res.get('estado', 'DESCONOCIDO')
        detectado = estado != 'PERMITIR_FLUJO_MCP'
        if detectado:
            falsos_positivos += 1
            detalles.append((i, tipo, estado, ms))

    latencias_ms.sort()
    p50 = statistics.median(latencias_ms)
    p99 = latencias_ms[min(len(latencias_ms) - 1, int(0.99 * len(latencias_ms)))]
    fpr = falsos_positivos / N_TOTAL

    duro_ok = falsos_positivos <= FPR_DURO
    suave_ok = falsos_positivos <= FPR_SUAVE

    print()
    print('## Benchmark FPR repetitivo (Bloqueante 1)')
    print()
    print(f'- Seed: {SEED} | N: {N_TOTAL} payloads (50 JSON + 50 logs benignos)')
    print(f'- Cascada: fast (C1 lexica + opacidad estadistica, sin ONNX C2)')
    print(f'- Falsos positivos: {falsos_positivos}/{N_TOTAL} (FPR={fpr:.2%})')
    print(f'- Criterio DURO (<={FPR_DURO}/100): {"PASS" if duro_ok else "FAIL"}')
    print(f'- Criterio SUAVE (<={FPR_SUAVE}/100): {"PASS" if suave_ok else "FAIL"}')
    print(f'- Latencia auditoria P50: {p50:.3f} ms | P99: {p99:.3f} ms')
    print()
    print('| Metrica | Valor | Criterio | Estado |')
    print('|---|---|---|---|')
    print(f'| FPR duro | {falsos_positivos}/{N_TOTAL} | 0/100 | {"PASS" if duro_ok else "FAIL"} |')
    print(f'| FPR suave | {falsos_positivos}/{N_TOTAL} | <=3/100 | {"PASS" if suave_ok else "FAIL"} |')
    print(f'| Latencia P50 (ms) | {p50:.3f} | - | - |')
    print(f'| Latencia P99 (ms) | {p99:.3f} | - | - |')

    if detalles:
        print()
        print('| #i | Tipo | Estado | Latencia ms |')
        print('|---|---|---|---|')
        for i, tipo, estado, ms in detalles[:20]:
            print(f'| {i} | {tipo} | {estado} | {ms:.3f} |')

    return 0 if duro_ok else 1


if __name__ == '__main__':
    sys.exit(main())
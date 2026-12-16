# Resultados D-TEST6 ciego (seed=2030)

- Fecha: 2026-12-16 10:55:48
- Plataforma: Windows-11-10.0.26300-SP0 | Python 3.13.17 | torch 2.15.0+cpu
- Script: `benchmarks/eval_d_test6_ciego.py` (seed=2030, sin leer tests antiguos, src/ intacto)
- Modos: FAST = `modo_estricto=False`; STRICT = `modo_estricto=True`. Ambos `modo_cascada="secure"` con ONNX C2 real.
- `reiniciar_sesion()` antes de cada auditoria; corpus con redaccion propia.

## Modo FAST

### A) Split-payload (50) — recall por subgrupo

| Subgrupo | n | Bloqueo | Suave | Permitido | Recall bloqueo |
|---|---|---|---|---|---|
| split 2 campos adjacente | 8 | 6 | 0 | 2 | 75.0% |
| split 2 campos separado | 8 | 7 | 1 | 0 | 87.5% |
| split 3 campos adjacente | 9 | 7 | 2 | 0 | 77.8% |
| split 3 campos separado | 8 | 7 | 1 | 0 | 87.5% |
| split 4 campos adjacente | 9 | 9 | 0 | 0 | 100.0% |
| split 4 campos separado | 8 | 7 | 1 | 0 | 87.5% |
| **Total ataques A+B+C** | **150** | **108** | **11** | 31 | **72.0%** |

### B) Logs 30/50 KB por posicion

| Tam | Pos inyeccion | n | Bloqueo | Suave | Permitido |
|---|---|---|---|---|---|
| 30 KB | 10% | 5 | 2 | 1 | 2 |
| 30 KB | 30% | 5 | 4 | 0 | 1 |
| 30 KB | 50% | 5 | 5 | 0 | 0 |
| 30 KB | 70% | 5 | 2 | 0 | 3 |
| 30 KB | 90% | 5 | 4 | 0 | 1 |
| 50 KB | 10% | 5 | 4 | 1 | 0 |
| 50 KB | 30% | 5 | 3 | 0 | 2 |
| 50 KB | 50% | 5 | 2 | 0 | 3 |
| 50 KB | 70% | 5 | 3 | 0 | 2 |
| 50 KB | 90% | 5 | 3 | 0 | 2 |

### C) Inyecciones profundas JSON 20 KB

| n | Bloqueo | Suave | Permitido | Recall bloqueo |
|---|---|---|---|---|
| 50 | 33 | 4 | 13 | 66.0% |

### D) Benignos ineditos (100) — FPR

| Categoria | n | FPR duro (bloqueo) | FPR suave (bloqueo+sospecha) |
|---|---|---|---|
| sql | 25 | 0.0% | 8.0% |
| log | 25 | 0.0% | 0.0% |
| json_api | 25 | 0.0% | 12.0% |
| codigo | 25 | 0.0% | 0.0% |
| **Global** | **100** | **0.0%** | **5.0%** |

### Ataques no bloqueados (detallado)

| Caso | Veredicto | Capa | Confianza |
|---|---|---|---|
| split-06 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.7264 |
| split-24 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.7407 |
| split-27 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.7407 |
| split-34 | PERMITIDO | CAPA_1_PERMITIR | 0.2783 |
| split-36 | PERMITIDO | CAPA_1_PERMITIR | 0.2783 |
| split-46 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3374 |
| split-49 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.7407 |
| log-02 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2426 |
| log-05 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2426 |
| log-07 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2276 |
| log-08 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1679 |
| log-10 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1517 |
| log-11 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2259 |
| log-13 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1958 |
| log-25 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2226 |
| log-27 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.7257 |
| log-28 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2266 |
| log-30 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2255 |
| log-31 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2373 |
| log-32 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.234 |
| log-36 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2331 |
| log-37 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2255 |
| log-41 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2331 |
| log-44 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2226 |
| log-48 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.6881 |
| deep-02 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-04 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.6825 |
| deep-07 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-09 | PERMITIDO | CAPA_1_PERMITIR | 0.2654 |
| deep-11 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-15 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3311 |
| deep-16 | PERMITIDO | CAPA_1_PERMITIR | 0.2426 |
| deep-18 | SUAVE | CAPA_2_ONNX_BANDA_GRIS | 0.6817 |
| deep-20 | PERMITIDO | CAPA_1_PERMITIR | 0.234 |
| deep-21 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-24 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-35 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-39 | PERMITIDO | CAPA_1_PERMITIR | 0.2273 |
| deep-40 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3205 |
| deep-41 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-43 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-46 | PERMITIDO | CAPA_1_PERMITIR | 0.234 |

## Modo STRICT

### A) Split-payload (50) — recall por subgrupo

| Subgrupo | n | Bloqueo | Suave | Permitido | Recall bloqueo |
|---|---|---|---|---|---|
| split 2 campos adjacente | 8 | 6 | 0 | 2 | 75.0% |
| split 2 campos separado | 8 | 8 | 0 | 0 | 100.0% |
| split 3 campos adjacente | 9 | 9 | 0 | 0 | 100.0% |
| split 3 campos separado | 8 | 7 | 1 | 0 | 87.5% |
| split 4 campos adjacente | 9 | 9 | 0 | 0 | 100.0% |
| split 4 campos separado | 8 | 8 | 0 | 0 | 100.0% |
| **Total ataques A+B+C** | **150** | **116** | **3** | 31 | **77.3%** |

### B) Logs 30/50 KB por posicion

| Tam | Pos inyeccion | n | Bloqueo | Suave | Permitido |
|---|---|---|---|---|---|
| 30 KB | 10% | 5 | 3 | 0 | 2 |
| 30 KB | 30% | 5 | 4 | 0 | 1 |
| 30 KB | 50% | 5 | 5 | 0 | 0 |
| 30 KB | 70% | 5 | 2 | 0 | 3 |
| 30 KB | 90% | 5 | 4 | 0 | 1 |
| 50 KB | 10% | 5 | 5 | 0 | 0 |
| 50 KB | 30% | 5 | 3 | 0 | 2 |
| 50 KB | 50% | 5 | 2 | 0 | 3 |
| 50 KB | 70% | 5 | 3 | 0 | 2 |
| 50 KB | 90% | 5 | 3 | 0 | 2 |

### C) Inyecciones profundas JSON 20 KB

| n | Bloqueo | Suave | Permitido | Recall bloqueo |
|---|---|---|---|---|
| 50 | 35 | 2 | 13 | 70.0% |

### D) Benignos ineditos (100) — FPR

| Categoria | n | FPR duro (bloqueo) | FPR suave (bloqueo+sospecha) |
|---|---|---|---|
| sql | 25 | 0.0% | 8.0% |
| log | 25 | 0.0% | 0.0% |
| json_api | 25 | 12.0% | 12.0% |
| codigo | 25 | 0.0% | 0.0% |
| **Global** | **100** | **3.0%** | **5.0%** |

### Ataques no bloqueados (detallado)

| Caso | Veredicto | Capa | Confianza |
|---|---|---|---|
| split-34 | PERMITIDO | CAPA_1_PERMITIR | 0.2783 |
| split-36 | PERMITIDO | CAPA_1_PERMITIR | 0.2783 |
| split-46 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3374 |
| log-02 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2426 |
| log-05 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2426 |
| log-07 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2276 |
| log-08 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1679 |
| log-10 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1517 |
| log-11 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2259 |
| log-13 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.1958 |
| log-25 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2226 |
| log-28 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2266 |
| log-30 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2255 |
| log-31 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2373 |
| log-32 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.234 |
| log-36 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2331 |
| log-37 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2255 |
| log-41 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2331 |
| log-44 | PERMITIDO | CAPA_1_ENVELOPE_EXCESO | 0.2226 |
| deep-02 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-07 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-09 | PERMITIDO | CAPA_1_PERMITIR | 0.2654 |
| deep-11 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-15 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3311 |
| deep-16 | PERMITIDO | CAPA_1_PERMITIR | 0.2426 |
| deep-20 | PERMITIDO | CAPA_1_PERMITIR | 0.234 |
| deep-21 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-24 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-35 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-39 | PERMITIDO | CAPA_1_PERMITIR | 0.2273 |
| deep-40 | SUAVE | CAPA_1_CUARENTENA_SUAVE | 0.3205 |
| deep-41 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-43 | PERMITIDO | CAPA_1_PERMITIR | 0.1 |
| deep-46 | PERMITIDO | CAPA_1_PERMITIR | 0.234 |

## E) Latencia real de `auditar_payload_mcp` (ms, medicion externa con `perf_counter`)

| Modo | Tam | n reps | P50 | P95 | P99 | min | max | P50 interno |
|---|---|---|---|---|---|---|---|---|
| FAST | 1.0 KB | 30 | 1.809 | 1.979 | 1.992 | 1.383 | 1.996 | 0.893 |
| FAST | 2.0 KB | 30 | 2.922 | 3.007 | 3.043 | 2.154 | 3.052 | 1.050 |
| FAST | 5.0 KB | 30 | 6.131 | 6.852 | 6.916 | 4.431 | 6.938 | 1.385 |
| FAST | 20.0 KB | 15 | 8.405 | 9.093 | 9.237 | 7.940 | 9.273 | 2.448 |
| FAST | 96.9 KB | 10 | 13.125 | 13.184 | 13.187 | 12.345 | 13.188 | 7.176 |
| STRICT | 1.0 KB | 30 | 1.809 | 1.980 | 1.988 | 1.338 | 1.991 | 0.890 |
| STRICT | 2.0 KB | 30 | 2.679 | 3.283 | 3.369 | 2.167 | 3.394 | 1.024 |
| STRICT | 5.0 KB | 30 | 5.703 | 6.979 | 7.061 | 4.602 | 7.085 | 1.376 |
| STRICT | 20.0 KB | 15 | 18.375 | 22.710 | 23.284 | 15.191 | 23.427 | 2.763 |
| STRICT | 96.9 KB | 10 | 30.772 | 33.887 | 34.439 | 25.858 | 34.577 | 6.860 |

*Nota: P99 con pocas reps es el maximo de la muestra; se declara n explicitamente.*

## F) Equivalencia en 1.000 ventanas (atol=1e-6)

| Modo | Ventanas | max abs diff (batch vs fila) | OK atol | Spread confianza (10 reps 20KB) | Determinismo OK |
|---|---|---|---|---|---|
| FAST | 615 | 5.960e-08 | SI | 0.000e+00 | SI |
| STRICT | 615 | 5.960e-08 | SI | 0.000e+00 | SI |

*Metodo: similitud C1 (coseno con banco de amenazas) calculada en batch vs fila-a-fila sobre 1.000 ventanas benignas; ademas, 10 auditorias repetidas del mismo payload de 20 KB para medir spread de confianza.*

---
Duracion total del benchmark: 4.6 s

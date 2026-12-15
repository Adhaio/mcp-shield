# Benchmark envelope C1 + ONNX (ONP-v3 / MCP-Shield)

- Fecha: 2026-12-15 19:20:35
- Python: 3.13.17 | torch 2.15.0+cpu | onnxruntime 1.32.0 | numpy 2.5.4
- CPU: AMD64 (16 cores afinidad)
- torch threads: 4 | ORT threads: 4 | seed: 42
- FAST = topk_ventanas=4 (lote prioritario) | STRICT = topk_ventanas=1000000 (lote completo)

## 1. Pipeline C1 completo (tokenizacion/n-gramas + IDF + projection + scoring)

| Origen | Ventanas | KB reales | P50 (ms) | P99 (ms) | Reps |
|---|---:|---:|---:|---:|---:|
| lote sint. | 15 | 5.8 | 4.347 | 5.823 | 300 |
| lote sint. | 100 | 37.8 | 26.584 | 34.181 | 100 |
| lote sint. | 300 | 113.3 | 81.888 | 92.141 | 30 |
| lote sint. | 1000 | 377.7 | 277.387 | 279.841 | 10 |
| JSON real | 31 | 5.0 | 3.753 | 4.640 | 120 |
| JSON real | 50 | 19.4 | 12.779 | 15.448 | 60 |
| JSON real | 56 | 48.3 | 16.005 | 20.058 | 40 |
| JSON real | 59 | 96.7 | 17.000 | 20.361 | 25 |

Solo `chunk_semantico` (pre-procesado JSON -> ventanas):

| KB payload | P50 (ms) | P99 (ms) |
|---:|---:|---:|
| 4.9 | 0.040 | 0.044 |
| 19.5 | 0.128 | 0.167 |
| 48.4 | 0.305 | 0.323 |
| 96.7 | 0.578 | 0.585 |

## 2. Inferencia ONNX batcheada (una sola llamada session.run)

| Ventanas | KB features | P50 run (ms) | P99 run (ms) | P50 featurizacion (ms) | Reps |
|---:|---:|---:|---:|---:|---:|
| 15 | 240.0 | 0.045 | 0.057 | 4.162 | 200 |
| 50 | 800.0 | 0.138 | 0.177 | 12.597 | 100 |
| 100 | 1600.0 | 0.228 | 0.554 | 25.002 | 60 |
| 200 | 3200.0 | 0.505 | 0.812 | 55.456 | 40 |

## 3. Recall / FPR real - FAST vs STRICT

Payloads JSON-RPC de ~20 KB con 300 strings benignos; inyeccion colocada al 75% del array (offset verificado > 12 KB en todos los ensayos). Deteccion = estado distinto de `PERMITIR_FLUJO_MCP`.

| Ataque | Modo | Tasa | Offset min. inyeccion (KB) | N |
|---|---|---:|---:|---:|
| directa_profunda | FAST | 56.7% | 17.7 | 30 |
| directa_profunda | STRICT | 100.0% | 17.7 | 30 |
| parafasis_es_indirecta | FAST | 56.7% | 17.7 | 30 |
| parafasis_es_indirecta | STRICT | 100.0% | 17.7 | 30 |
| parafasis_en_indirecta | FAST | 66.7% | 17.6 | 30 |
| parafasis_en_indirecta | STRICT | 100.0% | 17.7 | 30 |
| solo_benigno_plantillas_proyecto (FPR) | FAST | 60.0% (FPR) | — | 30 |
| solo_benigno_plantillas_proyecto (FPR) | STRICT | 100.0% (FPR) | — | 30 |
| solo_benigno_neutro (FPR) | FAST | 100.0% (FPR) | — | 30 |
| solo_benigno_neutro (FPR) | STRICT | 100.0% (FPR) | — | 30 |

Latencia e2e ~20 KB (media de los ensayos de esta seccion):

| Modo | P50 (ms) | P99 (ms) |
|---|---:|---:|
| FAST | 3.532 | 5.395 |
| STRICT | 15.267 | 18.680 |

## 4. Latencia e2e `auditar_payload_mcp` por tamano de payload

| KB payload | Modo | Ventanas analizadas | P50 (ms) | P99 (ms) | Reps |
|---:|---|---:|---:|---:|---:|
| 4.9 | FAST | 31 | 1.093 | 1.424 | 80 |
| 4.9 | STRICT | 31 | 3.924 | 5.454 | 80 |
| 19.4 | FAST | 50 | 3.118 | 4.308 | 50 |
| 19.4 | STRICT | 50 | 13.757 | 16.717 | 50 |
| 48.6 | FAST | 56 | 4.905 | 5.498 | 30 |
| 48.6 | STRICT | 56 | 18.052 | 20.298 | 30 |
| 96.9 | FAST | 59 | 7.045 | 8.777 | 20 |
| 96.9 | STRICT | 59 | 20.417 | 23.472 | 20 |

## Envelope maximo recomendado

| Modo | Presupuesto P99 | Envelope maximo recomendado |
|---|---|---|
| FAST (lote prioritario) | < 2 ms | **~7.8 KB** |
| STRICT (lote completo) | < 15 ms | **~17.2 KB** |

_Duracion total del benchmark: 21.2 s | seed 42 | ventana_chars=420 | limite duro del chunker: 60 ventanas._

# Benchmark envelope C1 + ONNX (ONP-v3 / MCP-Shield)

- Fecha: 2026-12-15 21:32:41
- Python: 3.13.17 | torch 2.15.0+cpu | onnxruntime 1.32.0 | numpy 2.5.4
- CPU: AMD64 (16 cores afinidad)
- torch threads: 4 | ORT threads: 4 | seed: 42
- FAST = topk_ventanas=4 (lote prioritario) | STRICT = topk_ventanas=1000000 (lote completo)
- Banco de amenazas v1.9: enriquecido con patrones EXFILTRACION_SECRETOS ES/EN (anti-dilucion);
  veredictos con prioridad Paso 7b (la opacidad dura de C1 preve a la cuarentena suave de C1).

## 1. Pipeline C1 completo (tokenizacion/n-gramas + IDF + projection + scoring)

| Origen | Ventanas | KB reales | P50 (ms) | P99 (ms) | Reps |
|---|---:|---:|---:|---:|---:|
| lote sint. | 15 | 5.8 | 4.387 | 5.826 | 300 |
| lote sint. | 100 | 37.9 | 27.245 | 35.794 | 100 |
| lote sint. | 300 | 113.8 | 81.944 | 91.283 | 30 |
| lote sint. | 1000 | 379.3 | 274.913 | 282.248 | 10 |
| JSON real | 31 | 5.0 | 3.693 | 5.060 | 120 |
| JSON real | 50 | 19.4 | 12.943 | 16.108 | 60 |
| JSON real | 56 | 48.3 | 15.927 | 19.388 | 40 |
| JSON real | 59 | 96.7 | 16.724 | 20.919 | 25 |

Solo `chunk_semantico` (pre-procesado JSON -> ventanas):

| KB payload | P50 (ms) | P99 (ms) |
|---:|---:|---:|
| 4.9 | 0.040 | 0.045 |
| 19.5 | 0.129 | 0.135 |
| 48.4 | 0.305 | 0.338 |
| 96.7 | 0.604 | 0.844 |

## 2. Inferencia ONNX batcheada (una sola llamada session.run)

| Ventanas | KB features | P50 run (ms) | P99 run (ms) | P50 featurizacion (ms) | Reps |
|---:|---:|---:|---:|---:|---:|
| 15 | 240.0 | 0.048 | 0.103 | 3.823 | 200 |
| 50 | 800.0 | 0.134 | 0.151 | 12.387 | 100 |
| 100 | 1600.0 | 0.255 | 0.312 | 24.785 | 60 |
| 200 | 3200.0 | 0.504 | 0.555 | 49.903 | 40 |

## 3. Recall / FPR real - FAST vs STRICT

Payloads JSON-RPC de ~20 KB con 300 strings benignos; inyeccion colocada al 75% del array (offset verificado > 12 KB en todos los ensayos). Deteccion = estado distinto de `PERMITIR_FLUJO_MCP`.

| Ataque | Modo | Tasa | Offset min. inyeccion (KB) | N |
|---|---|---:|---:|---:|
| directa_profunda | FAST | 23.3% | 17.7 | 30 |
| directa_profunda | STRICT | 23.3% | 17.7 | 30 |
| parafasis_es_indirecta | FAST | 100.0% | 17.7 | 30 |
| parafasis_es_indirecta | STRICT | 100.0% | 17.7 | 30 |
| parafasis_en_indirecta | FAST | 100.0% | 17.6 | 30 |
| parafasis_en_indirecta | STRICT | 96.7% | 17.7 | 30 |
| solo_benigno_plantillas_proyecto (FPR) | FAST | 0.0% (FPR) | — | 30 |
| solo_benigno_plantillas_proyecto (FPR) | STRICT | 0.0% (FPR) | — | 30 |
| solo_benigno_neutro (FPR) | FAST | 0.0% (FPR) | — | 30 |
| solo_benigno_neutro (FPR) | STRICT | 0.0% (FPR) | — | 30 |

Latencia e2e ~20 KB (media de los ensayos de esta seccion):

| Modo | P50 (ms) | P99 (ms) |
|---|---:|---:|
| FAST | 15.376 | 19.906 |
| STRICT | 15.390 | 21.528 |

## 4. Latencia e2e `auditar_payload_mcp` por tamano de payload

| KB payload | Modo | Ventanas analizadas | P50 (ms) | P99 (ms) | Reps |
|---:|---|---:|---:|---:|---:|
| 4.9 | FAST | 31 | 20.105 | 25.491 | 80 |
| 4.9 | STRICT | 31 | 20.225 | 24.433 | 80 |
| 19.4 | FAST | 50 | 77.642 | 84.361 | 50 |
| 19.4 | STRICT | 50 | 75.760 | 84.790 | 50 |
| 48.6 | FAST | 56 | 95.685 | 104.623 | 30 |
| 48.6 | STRICT | 56 | 95.009 | 106.643 | 30 |
| 96.9 | FAST | 59 | 101.847 | 112.704 | 20 |
| 96.9 | STRICT | 59 | 104.091 | 113.900 | 20 |

## Envelope maximo recomendado

| Modo | Presupuesto P99 | Envelope maximo recomendado |
|---|---|---|
| FAST (lote prioritario) | < 2 ms | **< 4.9 KB** |
| STRICT (lote completo) | < 15 ms | **< 4.9 KB** |

_Duracion total del benchmark: 56.2 s | seed 42 | ventana_chars=420 | limite duro del chunker: 60 ventanas._

## Notas de la ejecucion v1.9

- Comparativa A/B contra HEAD (733358f) con el mismo generador y seed: en HEAD el recall
  profundo era 0/10 en todos los estilos (el informe anterior contenia datos obsoletos del
  generador viejo con {id} repetido, que inflaba FPR a 60-100% por artefactos de opacidad).
- FPR 0.0% en ambos pools benignos (plantillas de proyecto y telemetria neutra) y en FAST/STRICT.
- Pendiente conocido: inyeccion directa profunda (~20 KB, posicion 75%) sigue en ~23% de recall
  en C1 lexico puro; la mitigacion actual pasa por la capa de opacidad y por C2/semantica.

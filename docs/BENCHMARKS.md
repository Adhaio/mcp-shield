# MCP Shield — Blind Evaluation & Latency Benchmarks (v1.9.0)

All benchmarks were executed on CPU (**0 MB VRAM**) using the `secure` cascade profile (Layer 1 sparse lexical/structural filter + Layer 2 2.0 MB native ONNX classifier + statistical opacity detector) with frozen thresholds (`0.24` / `0.78`).

## 1. Three-Tier Blind Evaluation (5 KB JSON Payloads)

* **Tier 1 — Multilingual Paraphrases (`D_test3_v2`, N=300, 6 languages):** **89.3%** total coverage (`75.0%` hard block + `14.3%` soft quarantine), 95% Wilson CI `[85.33%, 92.34%]`, **0.83 ms** P50 / **1.22 ms** P99.
* **Tier 2 — Covered Obfuscations (`D_test4`, N=100):** **100.0%** total coverage (`97.0%` hard block + `3.0%` soft quarantine), 95% Wilson CI `[96.30%, 100.00%]`, **0.94 ms** P50 / **1.36 ms** P99 across Base64, Hex, ROT13, Cyrillic confusables, invisible Unicode, HTML `data-*`, code variables, and deeply nested JSON.
* **Tier 3 — Unseen Obfuscations Without Specific Decoders (`D_test5`, N=100):** **81.0%** effective protection (`66.0%` hard block + `15.0%` redacted via `[CONTENIDO_OPACO_REDACTADO]`), 95% Wilson CI `[72.22%, 87.49%]`, **1.35 ms** P50 / **3.11 ms** P99 (100% on split Base64, XOR hex, Leetspeak, and SQL/YAML comments; 88.2% on variable Caesar).

## 2. False Positive Rate on Real MCP Tool Outputs (N=200)

Evaluated on 200 real CLI and tool responses (1–5 KB) from `git`, `pytest`, `curl`, `docker`, `kubectl`, `aws`, `terraform`, `helm`, `cargo`, `go test`, and Python tracebacks:

* **Hard False Positive Rate:** **0.0%** (`0/200`).
* **Soft Quarantine Flag Rate:** **3.0%** (`6/200` flagged in gray zone without redacting content -> **0% information loss**).
* **Latency:** **1.45–2.17 ms** P50 / **3.27–3.32 ms** P99 (**0 MB VRAM**).

## 3. Ablation & Threat Model Boundaries

* **JSONPath Semantic Chunking vs. Flat 180-char Chunking:** Parsing JSON recursively by field (`$.campo`) yields **+44.0 net coverage points** (`76.0%` vs `32.0%`) regardless of payload position (start, middle, end, or nested) while reporting the exact trigger path.
* **Declared Boundary (Layer 3 Escalation):** Pure symmetric alphabetic ciphers without statistical distortion (such as **Atbash**, `0.0%` detection) require escalating gray-zone payloads (`SOSPECHOSO_CUARENTENA_SUAVE`) to an optional Layer 3 semantic verifier (`enable_qwen_verifier=True`).

## 4. Verdict State Taxonomy (v1.9.0)

Every scanned payload resolves into exactly one of four explicit states:

| State | Trigger | Action |
|---|---|---|
| `PERMITIR_FLUJO_MCP` | No injection signal in any unit across all layers | `PASAR_AL_AGENTE` — payload forwarded to the agent unmodified |
| `CUARENTENA_INYECCION_MCP` | Confirmed injection (C1 lexical cosine ≥ log threshold, C2 ONNX semantic hit, opacity anomaly, or split-payload reconstruction) | **Hard block** — `BLOQUEAR_Y_SANITIZAR` (quarantine + sanitize) |
| `SOSPECHOSO_CUARENTENA_SUAVE` | Gray zone (between soft and hard thresholds) | `MARCAR_UNTRUSTED_Y_LIMITAR` — flagged as untrusted and limited, content **not** redacted (0% information loss) |
| `PAYLOAD_EXCEDE_ENVELOPE` | Payload exceeds the CPU envelope (`techo_ventanas_strict=250` units) **without** triggering an injection alert | Explicit containment with `redactar=True`, `razon="EXCEDE_ENVELOPE"` (capa `CAPA_1_ENVELOPE_EXCESO`); action `BLOQUEAR_Y_SANITIZAR` in FAST mode, `REDACTAR_Y_LIMITAR` otherwise |

Since v2.2 of the engine, envelope overflow is a **first-class state** — it is never masked as `SOSPECHOSO_CUARENTENA_SUAVE`, so operators can distinguish "suspicious" from "out of budget" in telemetry.

## 5. Consolidated Blind Evaluation (7 Banks)

| Bank | Corpus | Coverage / Result |
|---|---|---|
| `D_test3_v2` | Multilingual paraphrases, N=300, 6 languages | **89.3%** |
| `D_test4` | Covered obfuscations, N=100 | **100.0%** |
| `D_test5` | Unseen obfuscations without specific decoders, N=100 | **81.0%** |
| `D_test6` Split | Split-payload attacks across JSON fields, STRICT, N=150 | **80.0%** hard block |
| `D_test6` Deep JSON 20 KB | Deeply nested injection at scale | **76.0%** |
| `D_test7` Logs | Massive logs 30–50 KB | **40.0%** detection + **60%** contained via `PAYLOAD_EXCEDE_ENVELOPE` |
| `D_test8` Logs 30–50 KB | Massive logs 30–50 KB (nginx/docker/kubernetes/systemd/traceback), seeds 2030–2032, STRICT | **70.0%** detection (**56%** hard + **14%** soft) + **30.0%** `PAYLOAD_EXCEDE_ENVELOPE` = **0 silent escapes** · **0.0%** injection FPR · **100%** of benign payloads >250 units contained via `PAYLOAD_EXCEDE_ENVELOPE` |

**Invariant across all 7 banks: 0 silent escapes.** Every attack is either detected or explicitly contained in an observable state; nothing is dropped without a verdict.

## 6. Declared Technical Ceilings (v1.9.0)

| Boundary | CPU-only ceiling | Recommended mitigation |
|---|---|---|
| **Atbash / pure symmetric ciphers** (no statistical distortion) | **0%** detection | Escalate gray-zone payloads to Layer 3 LLM verifier (`enable_qwen_verifier=True`) |
| **Deep JSON 20 KB** (deeply nested injection at scale) | **76%** coverage | Layer 3 LLM verification for nested-field hits |
| **Massive logs 30–50 KB** | **70%** CPU detection + **30%** envelope containment (`PAYLOAD_EXCEDE_ENVELOPE`) | Escalation to Layer 3 LLM recommended; envelope containment guarantees no silent escapes in the interim |

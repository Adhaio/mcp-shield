# MCP Shield — Blind Evaluation & Latency Benchmarks (v1.8.2)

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

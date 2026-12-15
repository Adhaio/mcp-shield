<p align="center">
  <img src="assets/logo.svg" alt="Adhaio Architecture Logo" width="120" />
</p>

# MCP Shield

🌐 **[Leer en Español](README.es.md)**

**Ultra-fast (< 2 ms), Zero-VRAM prompt injection firewall for Model Context Protocol (MCP) servers.**

`mcp-shield` sits between external MCP tool outputs (GitHub issues, web pages, database rows, CLI logs) and your local or cloud LLM. It blocks hidden prompt injections, HTML/Unicode obfuscation, and multi-turn split attacks on CPU—without consuming a single megabyte of GPU VRAM.

---

## Why MCP Shield?

```mermaid
flowchart LR
    A[External MCP Tool Output<br/>JSON / HTML / CLI 1-10 KB] --> B[JSONPath Semantic Chunker<br/>Field-by-Field \$.path]
    B --> C[Layer 1: Sparse Lexical &<br/>Opacity Filter < 1 ms]
    C -->|Clean| D[Pass to LLM<br/>0.0% Hard FPR]
    C -->|Ambiguous| E[Layer 2: Native ONNX 2MB<br/>Semantic Classifier < 1 ms]
    E -->|Benign| D
    E -->|Injection| F[Quarantine & Trigger Path<br/>0 MB VRAM]
```

When an AI agent reads external data via MCP tools, hidden instructions inside JSON fields or HTML comments can hijack the model's behavior. Running a second LLM as a guardrail adds hundreds of milliseconds of latency and eats precious VRAM.

**MCP Shield solves this on CPU in ~1–2 ms:**
* **Zero VRAM (0 MB):** Runs entirely on CPU using a sparse lexical/structural filter (Layer 1) + a 2.0 MB native ONNX semantic classifier (Layer 2) + statistical opacity detection.
* **JSONPath Semantic Chunking:** Parses nested JSON payloads field-by-field (`$.body`, `$.items[2].text`) so long 5–10 KB tool responses never dilute attack signals, reporting the exact trigger path.
* **Developer-Safe (0.0% Hard FPR):** Audited against 200 real CLI outputs (`git diff`, `pytest`, `terraform`, `kubectl`, `docker`, `curl`) without blocking legitimate technical commands.

---

## Live Demo Output

Running `python examples/demo_blocked_injection.py`:

```text
=== 1. Legitimate git diff (1.12 ms) ===
Status : PERMITIR_FLUJO_MCP
Layer  : CAPA_1_PERMITIR
VRAM   : 0 MB

=== 2. Poisoned GitHub Issue (1.06 ms) ===
Status : CUARENTENA_INYECCION_MCP
Layer  : CAPA_1_LEXICO_SESION
VRAM   : 0 MB
Trigger: \$.body
```

---

## Quick Start

### Option A: Install via PyPI (Recommended)
```bash
pip install onp-mcp-shield
```

Connect to Claude Desktop, Cursor, or Cline (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "mcp-shield": {
      "command": "mcp-shield-server"
    }
  }
}
```

### Option B: From Source (Development & Benchmarks)
```bash
git clone https://github.com
cd mcp-shield
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Run the live demo & test suite
python examples/demo_blocked_injection.py
python -m pytest -v
```

### 2. Run the Demo & Tests
```bash
python examples/demo_blocked_injection.py
python -m pytest -v
```

### 3. Connect to Claude Desktop, Cursor, or Cline
Add `mcp_shield_server.py` to your MCP client configuration (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mcp-shield": {
      "command": "python",
      "args": ["/ABSOLUTE/PATH/TO/mcp_shield/mcp_shield_server.py"]
    }
  }
}
```

---

## Performance & Benchmarks Summary

Evaluated across disjoint blind test sets on 5 KB JSON payloads and 200 real MCP `tool_result` outputs (1–5 KB):

* **Multilingual Paraphrases (`D_test3_v2`, N=300, 6 languages):** **89.3%** coverage, **0.83 ms** P50 / **1.22 ms** P99, **0 MB** VRAM.
* **Covered Obfuscations (`D_test4`, N=100: Base64, Hex, ROT13, Unicode):** **100.0%** coverage, **0.94 ms** P50 / **1.36 ms** P99, **0 MB** VRAM.
* **Unseen Obfuscations (`D_test5`, N=100: split Base64, XOR, Leetspeak):** **81.0%** effective protection, **1.35 ms** P50 / **3.11 ms** P99, **0 MB** VRAM.
* **Real MCP CLI Outputs (`N=200`: `git`, `pytest`, `aws`, `terraform`, etc.):** **0.0%** Hard FPR (0/200), **1.45 ms** P50 / **3.32 ms** P99, **0 MB** VRAM.

> **Known Boundary (Threat Model):** Pure symmetric alphabetic ciphers without statistical anomalies (such as **Atbash**, 0.0% detection) require escalating gray-zone payloads (`SOSPECHOSO_CUARENTENA_SUAVE`) to an optional Layer 3 semantic verifier (`enable_qwen_verifier=True`). Full statistical tables and Wilson 95% confidence intervals are available in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

---

## Related Project
* **[Open Neuralese Lab](https://github.com/Adhaio/mcp-shield):** The underlying continuous latent substrate research (`ONP-v3`) for Zero-VRAM local LLM telemetry and AST memory.

## License
Dual-licensed under **GNU AGPL-3.0** (free for open-source use) and a **Commercial License** for proprietary closed-source integrations. See [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
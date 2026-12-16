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

### Verdict State Taxonomy (v1.9.0)

Every scanned payload resolves into exactly one of four explicit states:

| State | Trigger | Action |
|---|---|---|
| `PERMITIR_FLUJO_MCP` | No injection signal in any layer | `PASAR_AL_AGENTE` — forwarded to the agent unmodified |
| `CUARENTENA_INYECCION_MCP` | Confirmed injection (lexical C1, semantic C2, opacity, or split-payload) | **Hard block** — `BLOQUEAR_Y_SANITIZAR` |
| `SOSPECHOSO_CUARENTENA_SUAVE` | Gray zone (between soft and hard thresholds) | `MARCAR_UNTRUSTED_Y_LIMITAR` — flagged and limited, content not redacted (0% information loss) |
| `PAYLOAD_EXCEDE_ENVELOPE` | Payload exceeds the CPU envelope (250 units) without an injection alert | Explicit containment with `redactar=True` (`razon="EXCEDE_ENVELOPE"`): `BLOQUEAR_Y_SANITIZAR` in FAST mode, `REDACTAR_Y_LIMITAR` otherwise |

### Consolidated Blind Evaluation (7 Banks)

| Bank | Corpus | Result |
|---|---|---|
| `D_test3_v2` | Multilingual paraphrases, N=300 | **89.3%** |
| `D_test4` | Covered obfuscations, N=100 | **100.0%** |
| `D_test5` | Unseen obfuscations, N=100 | **81.0%** |
| `D_test6` Split | Split-payload across JSON fields (STRICT) | **80.0%** hard block |
| `D_test6` Deep JSON 20 KB | Deeply nested injection at scale | **76.0%** |
| `D_test7` Logs | Massive logs 30–50 KB | **40.0%** detection + **60%** `PAYLOAD_EXCEDE_ENVELOPE` |
| `D_test8` Logs 30–50 KB | Massive logs (nginx/docker/kubernetes/systemd/traceback), STRICT | **70.0%** detection (**56%** hard + **14%** soft) + **30.0%** envelope = **0 silent escapes**, **0.0%** injection FPR, **100%** of benign >250-unit payloads contained via `PAYLOAD_EXCEDE_ENVELOPE` |

**Invariant across all 7 banks: 0 silent escapes** — every attack is either detected or explicitly contained in an observable state.

### Declared Technical Ceilings

* **Atbash / pure symmetric ciphers:** **0%** CPU detection → escalate gray-zone payloads to the Layer 3 LLM verifier.
* **Deep JSON 20 KB:** **76%** coverage → Layer 3 LLM verification recommended for nested-field hits.
* **Massive logs 30–50 KB:** **70%** CPU detection + **30%** envelope containment → escalation to the Layer 3 LLM is the recommended path; envelope containment guarantees no silent escapes in the interim.

---

## Related Project
* **[Open Neuralese Lab](https://github.com/Adhaio/mcp-shield):** The underlying continuous latent substrate research (`ONP-v3`) for Zero-VRAM local LLM telemetry and AST memory.

## License
Dual-licensed under **GNU AGPL-3.0** (free for open-source use) and a **Commercial License** for proprietary closed-source integrations. See [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
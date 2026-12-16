# Security Policy — MCP Shield (ONP-v3) v1.9.0

MCP Shield is a **CPU-only prompt-injection firewall** for MCP servers (0 MB VRAM). This document describes its security guarantees, verdict model, declared technical ceilings, and how to report vulnerabilities.

*Spanish version: la taxonomía y los límites equivalen a los de [`README.es.md`](README.es.md) y [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).*

## 1. Verdict State Taxonomy

Every scanned payload resolves into exactly one of four explicit states — there are no silent drops and no implicit verdicts:

| State | Trigger | Action |
|---|---|---|
| `PERMITIR_FLUJO_MCP` | No injection signal in any layer (C1 lexical, C2 semantic ONNX, opacity, envelope) | `PASAR_AL_AGENTE` — forwarded to the agent unmodified |
| `CUARENTENA_INYECCION_MCP` | Confirmed injection (lexical cosine ≥ log threshold, ONNX semantic hit, statistical opacity anomaly, or split-payload reconstruction) | **Hard block** — `BLOQUEAR_Y_SANITIZAR` (quarantine + sanitize) |
| `SOSPECHOSO_CUARENTENA_SUAVE` | Gray zone (between soft and hard thresholds) | `MARCAR_UNTRUSTED_Y_LIMITAR` — flagged as untrusted and limited; content **not** redacted (0% information loss) |
| `PAYLOAD_EXCEDE_ENVELOPE` | Payload exceeds the CPU envelope (`techo_ventanas_strict=250` units) **without** triggering an injection alert | Explicit containment with `redactar=True` and `razon="EXCEDE_ENVELOPE"` (capa `CAPA_1_ENVELOPE_EXCESO`); action `BLOQUEAR_Y_SANITIZAR` in FAST mode, `REDACTAR_Y_LIMITAR` otherwise |

**Design invariant (all 7 blind banks): 0 silent escapes.** An attack is either detected or explicitly contained in an observable state; operators can always distinguish "suspicious" from "out of CPU budget" in telemetry.

## 2. Measured Security Guarantees

* **Injection false positive rate:** **0.0%** hard FPR on 200 real MCP tool outputs (`git`, `pytest`, `aws`, `terraform`, docker/k8s tracebacks, etc.) and 0.0% on all blind banks' benign corpora.
* **Benign containment:** 100% of benign payloads exceeding 250 units are contained via `PAYLOAD_EXCEDE_ENVELOPE` (redacted, never passed through unexamined).
* **Coverage:** 89.3% (multilingual paraphrases) · 100.0% (covered obfuscations) · 81.0% (unseen obfuscations) · 80.0% (split payload) · 76.0% (Deep JSON 20 KB) · 70.0% detection + 30% envelope containment (massive logs 30–50 KB). Full tables: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).
* **Resource envelope:** CPU-only, 0 MB VRAM; envelope ceiling of 250 analysis units per payload guarantees bounded latency (P50 ≈ 1–60 ms depending on mode and payload size).

## 3. Declared Technical Ceilings (Threat Model Boundaries)

| Boundary | CPU-only ceiling | Recommended mitigation |
|---|---|---|
| **Atbash / pure symmetric ciphers** (no statistical distortion) | **0%** detection | Escalate gray-zone payloads (`SOSPECHOSO_CUARENTENA_SUAVE`) to the optional Layer 3 LLM verifier (`enable_qwen_verifier=True`) |
| **Deep JSON 20 KB** (deeply nested injection at scale) | **76%** coverage | Layer 3 LLM verification for nested-field hits |
| **Massive logs 30–50 KB** | **70%** CPU detection + **30%** envelope containment | Escalation to Layer 3 LLM recommended; envelope containment guarantees 0 silent escapes in the interim |

These ceilings are **declared, not hidden**: any payload not resolved by the CPU layers lands in an explicit observable state rather than passing through silently.

## 4. Defense Architecture

1. **Layer 1 — Sparse lexical/structural filter (C1):** cosine similarity of windowed units against a frozen threat bank (C1 corpus), with clause subdivision for logs (`LIMITE_CLAUSULAS_LOG=80`) and split-payload reconstruction across neighboring windows.
2. **Layer 2 — ONNX semantic classifier (2.0 MB):** native ONNX semantic detection with frozen thresholds, plus a statistical opacity detector for encoding anomalies.
3. **Layer 3 (optional) — LLM semantic verifier:** off-CPU escalation path (`enable_qwen_verifier=True`) for the declared boundaries above.

Modes: `FAST` (bounded latency, hard-blocks envelope overflows) and `STRICT` (`modo_estricto`, deeper window sampling).

## 5. Supported Versions

| Version | Supported |
|---|---|
| 1.9.x | ✅ |
| < 1.9 | ❌ (upgrade to 1.9.0 for the explicit `PAYLOAD_EXCEDE_ENVELOPE` state and D_test7/8 log containment) |

## 6. Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

* Report privately to the maintainers via GitHub security advisories (Security tab → "Report a vulnerability") or by email to the contact listed in [`pyproject.toml`](pyproject.toml).
* Include: affected version, minimal reproducing payload or scenario, observed verdict state vs. expected state, and impact assessment.
* We aim to acknowledge reports within 72 hours and publish a fix or mitigation in the next patch release.

## 7. License

Dual-licensed: **AGPL-3.0** for open-source use, or a commercial license — see `LICENSE` and `COMMERCIAL_LICENSE.md`.
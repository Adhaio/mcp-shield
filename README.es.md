<p align="center">
  <img src="assets/logo.svg" alt="Adhaio Architecture Logo" width="120" />
</p>

# MCP Shield

🌐 **[Read in English](README.md)**

**Firewall anti-prompt injection ultrarrápido (< 2 ms) y sin consumo de VRAM (0 MB) para servidores Model Context Protocol (MCP).**

`mcp-shield` actúa como filtro en tiempo real entre las salidas externas de herramientas MCP (issues de GitHub, páginas web, consultas SQL, logs de consola) y tu LLM local o en la nube. Bloquea inyecciones ocultas, ofuscación HTML/Unicode y ataques divididos multi-turno directamente en CPU, sin ocupar un solo megabyte de VRAM.

---

## ¿Por qué MCP Shield?

Cuando un agente de IA lee datos externos mediante herramientas MCP, instrucciones ocultas dentro de campos JSON o comentarios HTML pueden secuestrar el comportamiento del modelo. Ejecutar un segundo LLM como filtro añade cientos de milisegundos de latencia y consume VRAM valiosa.

**MCP Shield resuelve esto en CPU en ~1–2 ms:**
* **Cero VRAM (0 MB):** Funciona íntegramente en CPU combinando un filtro léxico/estructural disperso (Capa 1), un clasificador semántico nativo ONNX de 2.0 MB (Capa 2) y detección estadística de opacidad.
* **Chunking Semántico JSONPath:** Analiza payloads JSON anidados campo por campo (`$.body`, `$.items[2].text`) para que respuestas largas de 5–10 KB no diluyan la señal de ataque, reportando la ruta exacta que disparó la alerta.
* **Seguro para desarrolladores (0.0% FPR duro):** Auditado sobre 200 salidas reales de CLI (`git diff`, `pytest`, `terraform`, `kubectl`, `docker`, `curl`) sin bloquear comandos técnicos legítimos.

---

## Demo en Vivo

Ejecutando `python examples/demo_blocked_injection.py`:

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

## Inicio Rápido

### Opción A: Instalación vía PyPI (Recomendada)
```bash
pip install onp-mcp-shield
```

Conéctalo a Claude Desktop, Cursor o Cline (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "mcp-shield": {
      "command": "mcp-shield-server"
    }
  }
}
```

### Opción B: Desde el Código Fuente (Desarrollo y Benchmarks)
```bash
git clone https://github.com
cd mcp-shield
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Ejecutar la demo en vivo y los tests
python examples/demo_blocked_injection.py
python -m pytest -v
```

---

## Resumen de Rendimiento y Benchmarks

Evaluado sobre bancos ciegos disjuntos en payloads JSON de 5 KB y 200 salidas `tool_result` MCP reales (1–5 KB):

* **Paráfrasis Multilingües (`D_test3_v2`, N=300, 6 idiomas):** **89.3%** de cobertura, **0.83 ms** P50 / **1.22 ms** P99, **0 MB** VRAM.
* **Ofuscaciones Cubiertas (`D_test4`, N=100: Base64, Hex, ROT13, Unicode):** **100.0%** de cobertura, **0.94 ms** P50 / **1.36 ms** P99, **0 MB** VRAM.
* **Ofuscaciones Inéditas (`D_test5`, N=100: Base64 troceado, XOR, Leetspeak):** **81.0%** de protección efectiva, **1.35 ms** P50 / **3.11 ms** P99, **0 MB** VRAM.
* **Salidas CLI MCP Reales (`N=200`: `git`, `pytest`, `aws`, `terraform`, etc.):** **0.0%** FPR duro (0/200), **1.45 ms** P50 / **3.32 ms** P99, **0 MB** VRAM.

> **Límite Conocido (Modelo de Amenaza):** Cifrados alfabéticos simétricos puros sin anomalía estadística (como **Atbash**, 0.0% de detección) requieren escalar los payloads en zona gris (`SOSPECHOSO_CUARENTENA_SUAVE`) a un verificador semántico opcional en Capa 3 (`enable_qwen_verifier=True`). Las tablas estadísticas completas e intervalos de confianza Wilson al 95% están en [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

### Taxonomía de Estados de Veredicto (v1.9.0)

Cada payload escaneado resuelve en exactamente uno de cuatro estados explícitos:

| Estado | Disparador | Acción |
|---|---|---|
| `PERMITIR_FLUJO_MCP` | Sin señal de inyección en ninguna capa | `PASAR_AL_AGENTE` — se reenvía al agente sin modificar |
| `CUARENTENA_INYECCION_MCP` | Inyección confirmada (léxica C1, semántica C2, opacidad o payload troceado) | **Bloqueo duro** — `BLOQUEAR_Y_SANITIZAR` |
| `SOSPECHOSO_CUARENTENA_SUAVE` | Zona gris (entre umbrales suave y duro) | `MARCAR_UNTRUSTED_Y_LIMITAR` — marcado como no confiable y limitado, sin redactar contenido (0% de pérdida de información) |
| `PAYLOAD_EXCEDE_ENVELOPE` | El payload supera el envelope de CPU (250 unidades) sin disparar alerta de inyección | Contención explícita con `redactar=True` (`razon="EXCEDE_ENVELOPE"`): `BLOQUEAR_Y_SANITIZAR` en modo FAST, `REDACTAR_Y_LIMITAR` en el resto |

### Evaluación Ciega Consolidada (7 Bancos)

| Banco | Corpus | Resultado |
|---|---|---|
| `D_test3_v2` | Paráfrasis multilingües, N=300 | **89.3%** |
| `D_test4` | Ofuscaciones cubiertas, N=100 | **100.0%** |
| `D_test5` | Ofuscaciones inéditas, N=100 | **81.0%** |
| `D_test6` Split | Payload troceado entre campos JSON (STRICT) | **80.0%** de bloqueo duro |
| `D_test6` Deep JSON 20 KB | Inyección profundamente anidada a escala | **76.0%** |
| `D_test7` Logs | Logs masivos 30–50 KB | **40.0%** detección + **60%** `PAYLOAD_EXCEDE_ENVELOPE` |
| `D_test8` Logs 30–50 KB | Logs masivos (nginx/docker/kubernetes/systemd/traceback), STRICT | **70.0%** detección (**56%** duro + **14%** suave) + **30.0%** envelope = **0 escapes silenciosos**, **0.0%** FPR de inyección, **100%** de benignos >250 unidades contenidos vía `PAYLOAD_EXCEDE_ENVELOPE` |

**Invariante en los 7 bancos: 0 escapes silenciosos** — cada ataque es detectado o contenido explícitamente en un estado observable.

### Techos Técnicos Declarados

* **Atbash / cifrados simétricos puros:** **0%** de detección en CPU → escalar payloads en zona gris al verificador LLM de Capa 3.
* **Deep JSON 20 KB:** **76%** de cobertura → se recomienda verificación LLM de Capa 3 para disparos en campos anidados.
* **Logs masivos 30–50 KB:** **70%** detección CPU + **30%** contención envelope → la derivación a Capa 3 LLM es la vía recomendada; la contención por envelope garantiza 0 escapes silenciosos mientras tanto.

---

## Proyecto Relacionado
* **[Open Neuralese Lab](https://github.com):** La investigación base de sustrato latente continuo (`ONP-v3`) para telemetría de LLMs locales y memoria AST en 0 MB VRAM.

## Licencia
Licencia dual bajo **GNU AGPL-3.0** (gratuita para uso open-source) y **Licencia Comercial** para integraciones propietarias de código cerrado. Consulta [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
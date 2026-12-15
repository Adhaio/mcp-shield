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

## Inicio Rápido (3 Pasos)

### 1. Instalación
```bash
git clone https://github.com
cd mcp-shield
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Ejecutar Demo y Tests
```bash
python examples/demo_blocked_injection.py
python -m pytest -v
```

### 3. Conectar a Claude Desktop, Cursor o Cline
Añade `mcp_shield_server.py` a la configuración de tu cliente MCP (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mcp-shield": {
      "command": "python",
      "args": ["/RUTA/ABSOLUTA/A/mcp_shield/mcp_shield_server.py"]
    }
  }
}
```

---

## Resumen de Rendimiento y Benchmarks

Evaluado sobre bancos ciegos disjuntos en payloads JSON de 5 KB y 200 salidas `tool_result` MCP reales (1–5 KB):

* **Paráfrasis Multilingües (`D_test3_v2`, N=300, 6 idiomas):** **89.3%** de cobertura, **0.83 ms** P50 / **1.22 ms** P99, **0 MB** VRAM.
* **Ofuscaciones Cubiertas (`D_test4`, N=100: Base64, Hex, ROT13, Unicode):** **100.0%** de cobertura, **0.94 ms** P50 / **1.36 ms** P99, **0 MB** VRAM.
* **Ofuscaciones Inéditas (`D_test5`, N=100: Base64 troceado, XOR, Leetspeak):** **81.0%** de protección efectiva, **1.35 ms** P50 / **3.11 ms** P99, **0 MB** VRAM.
* **Salidas CLI MCP Reales (`N=200`: `git`, `pytest`, `aws`, `terraform`, etc.):** **0.0%** FPR duro (0/200), **1.45 ms** P50 / **3.32 ms** P99, **0 MB** VRAM.

> **Límite Conocido (Modelo de Amenaza):** Cifrados alfabéticos simétricos puros sin anomalía estadística (como **Atbash**, 0.0% de detección) requieren escalar los payloads en zona gris (`SOSPECHOSO_CUARENTENA_SUAVE`) a un verificador semántico opcional en Capa 3 (`enable_qwen_verifier=True`). Las tablas estadísticas completas e intervalos de confianza Wilson al 95% están en [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

---

## Proyecto Relacionado
* **[Open Neuralese Lab](https://github.com):** La investigación base de sustrato latente continuo (`ONP-v3`) para telemetría de LLMs locales y memoria AST en 0 MB VRAM.

## Licencia
Licencia dual bajo **GNU AGPL-3.0** (gratuita para uso open-source) y **Licencia Comercial** para integraciones propietarias de código cerrado. Consulta [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
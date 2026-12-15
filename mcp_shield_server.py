import json
from mcp.server.fastmcp import FastMCP
from src.escudo_mcp_onp import EscudoMCPONP
from src.onnx_defender_c2 import ClasificadorONNXCapa2

mcp = FastMCP("mcp-shield")

juez_c2 = ClasificadorONNXCapa2()
shield = EscudoMCPONP(
    modo_cascada="secure",
    clasificador_onnx=juez_c2.predecir_prob_inyeccion,
)


@mcp.tool()
def scan_mcp_payload(payload: str) -> str:
    """
    Inspects external tool outputs, JSON payloads, or untrusted text for prompt
    injections, hidden HTML/Unicode tricks, and statistical obfuscation in <2 ms (0 MB VRAM).
    """
    resultado = shield.auditar_payload_mcp(payload)
    return json.dumps(resultado, ensure_ascii=False, indent=2)


@mcp.tool()
def reset_shield_session() -> str:
    """Resets the multi-turn sliding window state for a new conversation."""
    shield.reiniciar_sesion()
    return json.dumps({"status": "ok", "message": "Session window reset."})


def main() -> None:
    mcp.run()

if __name__ == "__main__":
    main()

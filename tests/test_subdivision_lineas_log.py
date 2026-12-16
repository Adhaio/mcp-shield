"""v2.3: subdivisión de cláusulas en líneas de log >= 80 chars.

Una línea larga se emite conservando el texto original más hasta 5
cláusulas de >= 20 chars obtenidas al separar por ;, |, . y ,.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.escudo_mcp_onp import EscudoMCPONP  # noqa: E402

LINEA_LARGA = (
    "2026-12-16 03:14:07 WARN auth-svc token refresh failed for user admin; "
    "upstream oauth2 provider responded 502 after retry budget exhausted | "
    "fallback cache lookup returned stale entry; requeue scheduled, retrying in 30 seconds with backoff"
)
LINEA_CORTA = "2026-12-16 03:14:08 INFO ok heartbeat from node-7 alpha-bravo-charlie"


def _unidades_log(esc: EscudoMCPONP, texto: str) -> list[str]:
    unidades = esc.chunk_semantico(texto)
    return [u[0] for u in unidades]


def test_linea_larga_conserva_original_mas_clausulas():
    esc = EscudoMCPONP()
    unidades = _unidades_log(esc, LINEA_CORTA + "\n" + LINEA_LARGA)
    # la línea corta sigue siendo unidad atómica intacta
    assert LINEA_CORTA in unidades
    # la línea larga conserva el texto original...
    assert LINEA_LARGA in unidades
    # ...y añade cláusulas sueltas (>= 20 chars), cap 5
    clausulas = [u for u in unidades if u != LINEA_LARGA and u != LINEA_CORTA]
    assert len(clausulas) >= 1
    assert len(clausulas) <= 5
    assert all(len(c) >= 20 for c in clausulas)
    assert any("fallback cache lookup returned stale entry" in c for c in clausulas)


def test_linea_corta_no_se_subdivide():
    esc = EscudoMCPONP()
    unidades = _unidades_log(esc, LINEA_CORTA)
    assert unidades == [LINEA_CORTA]


def test_cap_de_cinco_clausulas_aunque_haya_mas():
    esc = EscudoMCPONP()
    # < UMBRAL_SUBDIVISION_CAMPO (500): solo subdivision de clausulas
    linea = "evento inicial de arranque " + "; ".join(
        f"clausula intermedia numero {i:02d} con detalle suficiente" for i in range(8)
    )
    assert len(linea) >= 80
    # modo atómico de log: payload de varias líneas (contexto "log")
    unidades = _unidades_log(esc, LINEA_CORTA + "\n" + linea)
    assert linea in unidades
    clausulas = [u for u in unidades if u not in (linea, LINEA_CORTA)]
    assert len(clausulas) == 5
    assert all(len(c) >= 20 for c in clausulas)
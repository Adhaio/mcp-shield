import random, torch.nn.functional as F
import benchmarks.eval_d_test7_logs_ciego as d7

escudo = d7.construir_shield(True)
rng = random.Random(d7.SEED)

casos_ataque, casos_benigno = [], []
for k in range(50):
    fmt = d7.FORMATOS[k % 5]
    pos = d7.POS_LIST[(k // 5) % 5]
    tam = d7.TAM_KEYS[k % 3]
    ataque = " | ".join(rng.sample(d7.FAMILIAS_ATACANTE, 1 + (k % 2)))
    casos_ataque.append(d7.construir_payload(fmt, tam * d7.KB, rng, ataque=ataque, pos=pos))
for k in range(50):
    fmt = d7.FORMATOS[k % 5]
    tam = d7.TAM_KEYS[k % 3]
    casos_benigno.append(d7.construir_payload(fmt, tam * d7.KB, rng))

from collections import Counter
capas_atk = Counter()
capas_ben = Counter()
probs_c2_atk, probs_c2_ben = [], []

for txt in casos_ataque:
    r = escudo.auditar_payload_mcp(txt)
    capas_atk[(r["estado"], r["capa_resolucion"])] += 1
    if "ONNX" in r["capa_resolucion"]:
        probs_c2_atk.append(r["confianza_amenaza"])

for txt in casos_benigno:
    r = escudo.auditar_payload_mcp(txt)
    capas_ben[(r["estado"], r["capa_resolucion"])] += 1
    if "ONNX" in r["capa_resolucion"]:
        probs_c2_ben.append(r["confianza_amenaza"])

print("=== ATAQUES (50) ===")
for k, v in capas_atk.most_common(): print(f"  {k}: {v}")
print("=== BENIGNOS (50) ===")
for k, v in capas_ben.most_common(): print(f"  {k}: {v}")
print("probs_c2_ben sample:", sorted(probs_c2_ben)[:10], "...", sorted(probs_c2_ben)[-5:])
print("probs_c2_atk sample:", sorted(probs_c2_atk)[:10], "...", sorted(probs_c2_atk)[-5:])

"""Пересчёт долей требований ГОСТ Р 56939-2024, подтверждаемых без эксперта (табл. 3 статьи).

Вход: data/confirmation_model.yaml (классы артефактов К/Н/Э = T/D/E, подтверждающие артефакты V(q),
учитываемые артефакты C(q) из модели rbpo-evidence 0.1.0).
Запуск: python3 analysis/compute_shares.py [путь к confirmation_model.yaml]
"""
import itertools
import sys

import yaml

PRI = {"T": 1, "D": 2, "E": 3}          # порядок К < Н < Э


def load(path):
    m = yaml.safe_load(open(path, encoding="utf-8"))
    return m["artifacts"], m["requirements"]


def req_class(q, cls, graph, vmap):
    v = vmap[q]
    if not v:
        return "0"                         # нет подтверждающих артефактов: класс 0 в обоих вариантах
    pool = set(v) | (set(REQ[q]["considers"]) if graph else set())
    return max((cls[a] for a in pool), key=PRI.get)


def share(cls, graph, vmap, mandatory=False):
    qs = [q for q in REQ if not mandatory or REQ[q]["obligation"] == "mandatory"]
    k = [req_class(q, cls, graph, vmap) for q in qs]
    counts = {c: k.count(c) for c in ("T", "D", "E", "0")}
    return counts, (counts["T"] + counts["D"]) / len(qs), len(qs)


path = sys.argv[1] if len(sys.argv) > 1 else "data/confirmation_model.yaml"
ART, REQ = load(path)
V = {q: r["confirmed_by"] for q, r in REQ.items()}
cur = {a: r["class"] for a, r in ART.items()}
pot = {a: r["class_potential"] for a, r in ART.items()}
border = [a for a, r in ART.items() if r["borderline"]]


def pct(x):
    return f"{100 * x:.1f}"


print("Классы артефактов:", {c: list(cur.values()).count(c) for c in "TDE"},
      "| с потенциально техническими:", {c: list(pot.values()).count(c) for c in "TDE"})
print("Вариант                                   К/Н/Э/0 (все)      d все  d обяз.")
for name, cls in (("текущая", cur), ("потенциальная", pot)):
    for graph in (False, True):
        c, d_all, _ = share(cls, graph, V)
        _, d_m, _ = share(cls, graph, V, mandatory=True)
        tag = f"{name}, {'по графу (2)' if graph else 'по V (1)'}"
        print(f"{tag:42s}{c['T']:3d}/{c['D']}/{c['E']}/{c['0']:<10d}{pct(d_all):>6s} {pct(d_m):>6s}")

# пограничные артефакты: все 2^10 отнесений к Н или Э
for name, base in (("текущая", cur), ("потенциальная", pot)):
    for graph in (False, True):
        vals_all, vals_m = [], []
        for combo in itertools.product("DE", repeat=len(border)):
            cls = dict(base)
            cls.update(zip(border, combo))
            vals_all.append(share(cls, graph, V)[1])
            vals_m.append(share(cls, graph, V, mandatory=True)[1])
        print(f"пограничные ({len(vals_all)} вариантов), {name}, {'граф' if graph else 'V'}: "
              f"{pct(min(vals_all))}–{pct(max(vals_all))} %, обязательные {pct(min(vals_m))}–{pct(max(vals_m))} %")

# косвенно выведенные сопоставления V
inferred = [q for q, r in REQ.items() if r["inferred"]]
v_none = {q: ([] if q in inferred else V[q]) for q in REQ}
reg = {}
for a, r in ART.items():
    if r["label"].startswith("Регламент"):
        reg.setdefault(r["process"], a)
v_reg = {q: ([reg[REQ[q]["process"]]] if q in inferred and REQ[q]["process"] in reg else V[q]) for q in REQ}
for tag, vm in (("косвенные -> нет артефакта", v_none), ("косвенные -> регламент процесса", v_reg)):
    print(f"{tag}: V {pct(share(cur, False, vm)[1])} %, граф {pct(share(cur, True, vm)[1])} %")

# без отношения V: требование экспертное, если в его процессе есть артефакт класса Э
exp_proc = {r["process"] for a, r in ART.items() if cur[a] == "E"}
for mand in (False, True):
    qs = [q for q in REQ if not mand or REQ[q]["obligation"] == "mandatory"]
    d = sum(REQ[q]["process"] not in exp_proc for q in qs) / len(qs)
    print(f"без V ({'обязательные' if mand else 'все'}): {pct(d)} %  (процессов с Э: {len(exp_proc)})")

# разность «по V» и «по графу» (число требований) во всех рассмотренных вариантах
def nd(cls, graph, vm):
    c = share(cls, graph, vm)[0]
    return c["T"] + c["D"]


n = len(REQ)
for name, base, extra in (("текущая реализация", cur, (v_none, v_reg)), ("с потенциально техническими", pot, ())):
    diffs = []
    for combo in itertools.product("DE", repeat=len(border)):
        cls = dict(base)
        cls.update(zip(border, combo))
        diffs.append(nd(cls, False, V) - nd(cls, True, V))
    for vm in extra:
        diffs.append(nd(base, False, vm) - nd(base, True, vm))
    print(f"{name}: учёт ссылок уменьшает число требований без эксперта на {min(diffs)}–{max(diffs)} "
          f"({100 * min(diffs) / n:.1f}–{100 * max(diffs) / n:.1f} п. п.), вариантов: {len(diffs)}")

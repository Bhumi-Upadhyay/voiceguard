"""Fail-closed audit engine + parallel runner.

Invariants:
  * Stateless per call -> results are independent of processing order and worker count.
  * Fail-closed: a call that cannot be parsed or makes a rule raise is flagged AUDIT_ERROR,
    never silently passed.
  * Oversized turns are truncated for regex safety AND flagged for review.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import time
from collections import Counter

from .models import AGENT, CUSTOMER, Call, Violation
from .rules import MAX_TURN_CHARS, RULES, RULE_IDS, SEVERITY, Prepared
from .text import clean

MAX_HITS_PER_RULE = 3


def prepare(call: Call) -> Prepared:
    speakers, raw, low, oversized = [], [], [], []
    for i, t in enumerate(call.turns):
        if t.speaker not in (AGENT, CUSTOMER):
            raise ValueError(f"unknown speaker {t.speaker!r}")
        if not isinstance(t.text, str):
            raise TypeError("turn text must be str")
        text = t.text
        if len(text) > MAX_TURN_CHARS:
            oversized.append(i)
            text = text[:MAX_TURN_CHARS]
        c = clean(text)
        speakers.append(t.speaker)
        raw.append(c)
        low.append(c.lower())
    return Prepared(call.start_hour, speakers, raw, low, oversized)


def audit_call(call: Call) -> list:
    cid = getattr(call, "call_id", -1)
    try:
        p = prepare(call)
    except Exception as exc:  # fail closed
        return [Violation(cid, "AUDIT_ERROR", SEVERITY["AUDIT_ERROR"], -1, f"unparseable call: {type(exc).__name__}")]
    out = []
    for i in p.oversized:
        out.append(Violation(cid, "AUDIT_ERROR", SEVERITY["AUDIT_ERROR"], i, f"turn > {MAX_TURN_CHARS} chars truncated; needs review"))
    for spec in RULES:
        try:
            hits = spec.fn(p)
        except Exception as exc:  # fail closed
            out.append(Violation(cid, "AUDIT_ERROR", SEVERITY["AUDIT_ERROR"], -1, f"{spec.id} raised {type(exc).__name__}"))
            continue
        for idx, ev in hits[:MAX_HITS_PER_RULE]:
            out.append(Violation(cid, spec.id, spec.severity, idx, ev))
    return out


# ------------------------------------------------------------------ parallel runner
def _chunk(args):
    from .generator import generate  # local import keeps worker start-up cheap

    seed, heldout, start, stop, keep_samples = args
    tp, fp, fn = Counter(), Counter(), Counter()
    found, sev = Counter(), Counter()
    dirty = flagged_dirty = clean_n = flagged_clean = critical_missed = 0
    lat = []
    samples, misses = [], []
    for idx in range(start, stop):
        lc = generate(seed, idx, heldout)
        t0 = time.perf_counter()
        viol = audit_call(lc.call)
        lat.append(time.perf_counter() - t0)
        pred = {v.rule for v in viol if v.rule != "AUDIT_ERROR"}
        truth = lc.labels
        for r in RULE_IDS:
            if r in pred and r in truth:
                tp[r] += 1
            elif r in pred:
                fp[r] += 1
            elif r in truth:
                fn[r] += 1
        for v in viol:
            found[v.rule] += 1
            sev[v.severity] += 1
        if truth:
            dirty += 1
            flagged_dirty += bool(pred & truth)
            if (truth - pred) and any(SEVERITY[r] == "critical" for r in truth - pred):
                critical_missed += 1
        else:
            clean_n += 1
            flagged_clean += bool(pred)
        if keep_samples:
            if viol and len(samples) < 40:
                samples.append((lc.call, viol, sorted(truth)))
            if (truth - pred or pred - truth) and len(misses) < 40:
                misses.append((lc.call, viol, sorted(truth)))
    return dict(tp=tp, fp=fp, fn=fn, found=found, sev=sev, dirty=dirty, flagged_dirty=flagged_dirty,
                clean=clean_n, flagged_clean=flagged_clean, critical_missed=critical_missed,
                lat=lat, samples=samples, misses=misses)


def _pct(sorted_vals, q):
    return sorted_vals[min(len(sorted_vals) - 1, int(q * len(sorted_vals)))] if sorted_vals else 0.0


def run_audit(n: int, seed: int = 7, heldout: bool = False, workers: int | None = None,
              chunk: int = 2000, keep_samples: bool = True) -> dict:
    workers = workers or os.cpu_count() or 1
    tasks = [(seed, heldout, s, min(s + chunk, n), keep_samples) for s in range(0, n, chunk)]
    t0 = time.perf_counter()
    if workers == 1:
        results = [_chunk(t) for t in tasks]
    else:
        with mp.Pool(workers) as pool:
            results = list(pool.imap_unordered(_chunk, tasks))
    wall = time.perf_counter() - t0

    agg = {k: Counter() for k in ("tp", "fp", "fn", "found", "sev")}
    scal = Counter()
    lat, samples, misses = [], [], []
    for r in results:
        for k in agg:
            agg[k].update(r[k])
        for k in ("dirty", "flagged_dirty", "clean", "flagged_clean", "critical_missed"):
            scal[k] += r[k]
        lat.extend(r["lat"])
        samples.extend(r["samples"])
        misses.extend(r["misses"])
    lat.sort()
    per_rule = {}
    for rid in RULE_IDS:
        t, f, m = agg["tp"][rid], agg["fp"][rid], agg["fn"][rid]
        prec = t / (t + f) if t + f else 1.0
        rec = t / (t + m) if t + m else 1.0
        per_rule[rid] = dict(tp=t, fp=f, fn=m, precision=prec, recall=rec,
                             f1=(2 * prec * rec / (prec + rec)) if prec + rec else 0.0)
    cpu = sum(lat)
    return dict(
        n=n, seed=seed, heldout=heldout, workers=workers, wall_s=wall,
        calls_per_s_wall=n / wall if wall else 0.0,
        audit_cpu_s=cpu, calls_per_s_per_core=n / cpu if cpu else 0.0,
        latency_us=dict(p50=_pct(lat, .5) * 1e6, p95=_pct(lat, .95) * 1e6, p99=_pct(lat, .99) * 1e6, max=(lat[-1] * 1e6 if lat else 0)),
        per_rule=per_rule, found=dict(agg["found"]), severity=dict(agg["sev"]),
        dirty=scal["dirty"], flagged_dirty=scal["flagged_dirty"], clean=scal["clean"],
        flagged_clean=scal["flagged_clean"], critical_missed=scal["critical_missed"],
        call_recall=scal["flagged_dirty"] / scal["dirty"] if scal["dirty"] else 1.0,
        clean_fp_rate=scal["flagged_clean"] / scal["clean"] if scal["clean"] else 0.0,
        samples=sorted(samples, key=lambda s: s[0].call_id), misses=sorted(misses, key=lambda s: s[0].call_id),
    )
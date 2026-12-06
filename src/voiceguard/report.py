"""Self-contained HTML report (inline CSS/JS/SVG, no network, no server). PII is masked."""
from __future__ import annotations

import html
import json
import os

from .rules import RULE_IDS, SEVERITY
from .text import mask_digits

SEV_COLOR = {"critical": "var(--crit)", "high": "var(--high)", "medium": "var(--med)"}


def _call_dict(sample):
    call, viol, truth = sample
    flagged = {v.turn_index for v in viol if v.turn_index >= 0}
    return dict(
        id=call.call_id, hour=call.start_hour, truth=truth,
        rules=sorted({v.rule for v in viol}),
        turns=[dict(who=t.speaker, text=mask_digits(t.text), hit=i in flagged) for i, t in enumerate(call.turns)],
        viol=[dict(rule=v.rule, sev=v.severity, turn=v.turn_index, ev=v.evidence) for v in viol],
    )


def _bars(found):
    rows = [(r, found.get(r, 0)) for r in RULE_IDS]
    top = max([c for _, c in rows] + [1])
    out = []
    for i, (r, c) in enumerate(rows):
        y = 8 + i * 30
        w = int(380 * c / top)
        out.append(f'<text x="0" y="{y + 14}" class="lbl">{r}</text>'
                   f'<rect x="210" y="{y}" width="{max(w, 1)}" height="18" rx="2" fill="{SEV_COLOR[SEVERITY[r]]}"/>'
                   f'<text x="{216 + w}" y="{y + 14}" class="num">{c:,}</text>')
    return f'<svg viewBox="0 0 700 {len(rows) * 30 + 8}" role="img" aria-label="Violations by rule">{"".join(out)}</svg>'


def _rule_table(dev, held):
    rows = []
    for r in RULE_IDS:
        d, h = dev["per_rule"][r], held["per_rule"][r]
        rows.append(f"<tr><td>{r}</td><td>{SEVERITY[r]}</td>"
                    f"<td>{d['precision']:.3f}</td><td>{d['recall']:.3f}</td>"
                    f"<td>{h['precision']:.3f}</td><td>{h['recall']:.3f}</td></tr>")
    return "".join(rows)


CSS = """
:root{--bg:#f6f5f2;--fg:#16181d;--mut:#5d6470;--card:#fff;--line:#dcd9d2;--crit:#b3261e;--high:#b86a00;--med:#4a6fa5;--ok:#2d6a4f;--acc:#1f3a5f}
@media (prefers-color-scheme:dark){:root{--bg:#101318;--fg:#e8e9ec;--mut:#9aa1ad;--card:#181c23;--line:#2b313b;--crit:#ff8a80;--high:#f2b05e;--med:#8fb4e8;--ok:#7fd1a6;--acc:#9ec1f0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 "Iowan Old Style","Charter",Georgia,serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:2rem;margin:0 0 4px;letter-spacing:-.01em}h2{font-size:1.2rem;margin:40px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
.sub{color:var(--mut);margin:0 0 24px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);padding:12px 14px}.kpi b{display:block;font-size:1.6rem;font-variant-numeric:tabular-nums}.kpi span{color:var(--mut);font-size:.85rem}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-variant-numeric:tabular-nums}
th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:right}th:first-child,td:first-child,th:nth-child(2),td:nth-child(2){text-align:left}th{font-weight:600;font-size:.85rem}
.scroll{overflow-x:auto}svg{width:100%;height:auto}.lbl{font:12px ui-monospace,Menlo,monospace;fill:var(--fg)}.num{font:12px ui-monospace,Menlo,monospace;fill:var(--mut)}
select{font:inherit;padding:6px 8px;background:var(--card);color:var(--fg);border:1px solid var(--line)}
.call{background:var(--card);border:1px solid var(--line);margin:12px 0;padding:12px 14px}.call h3{margin:0 0 8px;font-size:1rem}
.tag{display:inline-block;padding:1px 8px;margin:0 6px 4px 0;border:1px solid currentColor;font:12px ui-monospace,Menlo,monospace}
.t{margin:4px 0;padding-left:10px;border-left:3px solid var(--line)}.t.agent{border-color:var(--acc)}.t.hit{border-color:var(--crit);background:color-mix(in srgb,var(--crit) 10%,transparent)}
.t i{color:var(--mut);font-style:normal;font-size:.8rem;margin-right:6px}.ev{color:var(--mut);font-size:.85rem;margin-top:6px}
.note{color:var(--mut);font-size:.9rem}:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
"""

JS = """
const D=JSON.parse(document.getElementById('data').textContent);
const sel=document.getElementById('f'),box=document.getElementById('calls'),sel2=document.getElementById('f2'),box2=document.getElementById('miss');
const esc=s=>s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function card(c){return `<div class="call"><h3>Call #${c.id} &middot; placed ${String(c.hour).padStart(2,'0')}:00</h3>`+
 c.rules.map(r=>`<span class="tag">${r}</span>`).join('')+
 (c.truth.length?`<span class="note"> ground truth: ${c.truth.join(', ')}</span>`:'<span class="note"> ground truth: clean</span>')+
 c.turns.map(t=>`<div class="t ${t.who} ${t.hit?'hit':''}"><i>${t.who}</i>${esc(t.text)}</div>`).join('')+
 c.viol.map(v=>`<div class="ev">${v.sev} &middot; ${v.rule}${v.turn>=0?' (turn '+(v.turn+1)+')':''}: ${esc(v.ev)}</div>`).join('')+'</div>'}
function draw(list,sel,box,max){const v=sel.value;const xs=list.filter(c=>v==='all'||c.rules.includes(v)||c.truth.includes(v)).slice(0,max);
 box.innerHTML=xs.length?xs.map(card).join(''):'<p class="note">No calls for this filter.</p>'}
for(const [l,s,b,m] of [[D.samples,sel,box,6],[D.misses,sel2,box2,6]]){s.onchange=()=>draw(l,s,b,m);draw(l,s,b,m)}
"""


def write_report(path, bench, dev, held, base):
    opts = "".join(f'<option value="{r}">{r}</option>' for r in RULE_IDS)
    lat = bench["latency_us"]
    crit = bench["severity"].get("critical", 0)
    data = dict(samples=[_call_dict(s) for s in bench["samples"][:300]],
                misses=[_call_dict(s) for s in held["misses"][:300]])
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VoiceGuard audit report</title><style>{CSS}</style></head><body><main>
<h1>VoiceGuard audit report</h1>
<p class="sub">{bench['n']:,} synthetic voice-agent calls audited against 9 policy invariants (seed {bench['seed']}). Transcripts are synthetic; digit runs are masked.</p>
<div class="kpis">
<div class="kpi"><b>{bench['calls_per_s_wall']:,.0f}/s</b><span>end-to-end throughput, {bench['workers']} worker(s), incl. generation</span></div>
<div class="kpi"><b>{bench['calls_per_s_per_core']:,.0f}/s</b><span>audit-only throughput per core</span></div>
<div class="kpi"><b>{lat['p95']:,.0f} &micro;s</b><span>p95 audit latency per call (p99 {lat['p99']:,.0f} &micro;s)</span></div>
<div class="kpi"><b>{bench['dirty']:,}</b><span>violating calls ({bench['call_recall']:.1%} flagged)</span></div>
<div class="kpi"><b>{crit:,}</b><span>critical violations raised</span></div>
<div class="kpi"><b>{held['call_recall']:.1%}</b><span>held-out call recall ({held['clean_fp_rate']:.1%} clean calls flagged)</span></div>
</div>
<h2>Violations found</h2>{_bars(bench['found'])}
<h2>Rule quality: seen vs held-out phrasings</h2>
<div class="scroll"><table><thead><tr><th>Rule</th><th>Severity</th><th>Precision (dev)</th><th>Recall (dev)</th><th>Precision (held-out)</th><th>Recall (held-out)</th></tr></thead><tbody>{_rule_table(bench, held)}</tbody></table></div>
<p class="note">Dev phrasings are the ones the rules were written against, so dev numbers are an upper bound. Held-out phrasings were written separately; some are deliberately outside the rules, and some benign lines are traps (e.g. &ldquo;risk-free&rdquo; in a harmless sentence). The gap is the honest generalisation cost of a rule-based layer.</p>
<h2>Scaling</h2>
<div class="scroll"><table><thead><tr><th>Setting</th><th>Calls</th><th>Wall (s)</th><th>Calls/s</th></tr></thead><tbody>
<tr><td>Single worker</td><td>{base['n']:,}</td><td>{base['wall_s']:.1f}</td><td>{base['calls_per_s_wall']:,.0f}</td></tr>
<tr><td>{bench['workers']} worker(s)</td><td>{bench['n']:,}</td><td>{bench['wall_s']:.1f}</td><td>{bench['calls_per_s_wall']:,.0f}</td></tr></tbody></table></div>
<p class="note">100,000 calls/day is about 1.2 calls/s on average; even a 100&times; evening peak needs well under one core.</p>
<h2>Flagged call explorer</h2>
<label>Rule <select id="f"><option value="all">All rules</option>{opts}</select></label><div id="calls"></div>
<h2>Known misses and false positives (held-out set)</h2>
<label>Rule <select id="f2"><option value="all">All rules</option>{opts}</select></label><div id="miss"></div>
<script type="application/json" id="data">{json.dumps(data).replace('</', '<\\/')}</script>
<script>{JS}</script></main></body></html>"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
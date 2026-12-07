"""Pagina HTML autonoma per il grafo del caso (JavaScript senza librerie, nessuna risorsa esterna)."""

from __future__ import annotations

import html
from typing import Any, Dict

PAGE = r"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>Grafo del caso: __TITLE__</title>
<style>
:root { color-scheme: light dark; --bg:#fff; --fg:#1d1d1f; --mut:#666; --line:#c9ced6; --panel:#f6f8fa; }
@media (prefers-color-scheme: dark) { :root { --bg:#16181d; --fg:#e8e8ea; --mut:#9aa0a8; --line:#444b57; --panel:#1f2229; } }
* { box-sizing: border-box; }
body { margin:0; font-family: system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--fg); display:flex; height:100vh; }
#main { flex:1; display:flex; flex-direction:column; min-width:0; }
#bar { display:flex; flex-wrap:wrap; gap:.6rem 1rem; align-items:center; padding:.6rem 1rem; border-bottom:1px solid var(--line); font-size:.85rem; }
#bar h1 { font-size:1rem; margin:0 .5rem 0 0; }
#bar label { display:inline-flex; gap:.25rem; align-items:center; }
#bar input[type=search], #bar select { background:var(--panel); color:var(--fg); border:1px solid var(--line); border-radius:4px; padding:.2rem .4rem; }
#stage { flex:1; position:relative; min-height:0; }
svg { width:100%; height:100%; display:block; cursor:grab; }
#side { width:360px; max-width:40vw; border-left:1px solid var(--line); background:var(--panel); overflow:auto; padding:1rem; font-size:.85rem; }
#side h2 { font-size:.95rem; margin:.2rem 0 .5rem; } #side h3 { font-size:.85rem; margin:1rem 0 .3rem; color:var(--mut); text-transform:uppercase; letter-spacing:.04em; }
.badge { color:#fff; border-radius:4px; padding:1px 7px; font-size:.75rem; margin-right:5px; white-space:nowrap; }
.item { padding:.35rem 0; border-bottom:1px solid var(--line); overflow-wrap:anywhere; }
.item.click { cursor:pointer; } .item.click:hover { background:rgba(127,127,127,.12); }
.mut { color:var(--mut); } code { overflow-wrap:anywhere; }
.legend { display:flex; gap:.4rem; flex-wrap:wrap; margin:.4rem 0; } .legend span { font-size:.75rem; }
text.lbl { font-size:10px; fill:var(--fg); pointer-events:none; paint-order:stroke; stroke:var(--bg); stroke-width:3px; }
.node { cursor:pointer; } .node.dim, .edge.dim { opacity:.12; } .node.sel path { stroke-width:3; }
.edge { stroke:var(--line); fill:none; }
noscript { padding:1rem; }
</style></head><body>
<div id="main">
  <div id="bar">
    <h1>Grafo del caso: __TITLE__</h1>
    <label>Gravita' minima <select id="sev"></select></label>
    <span id="types"></span>
    <label><input id="q" type="search" placeholder="cerca entita'"></label>
    <label><input id="multi" type="checkbox"> solo correlate (2+ fonti)</label>
    <span class="mut" id="stats"></span>
  </div>
  <div id="stage"><svg id="svg" xmlns="http://www.w3.org/2000/svg"><defs><marker id="arr" viewBox="0 0 10 10" refX="5" refY="5" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="11" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="#8a929e"/></marker></defs><g id="vp"><g id="edges"></g><g id="nodes"></g></g></svg></div>
  <noscript>Questa pagina richiede JavaScript (nessuna risorsa esterna viene caricata).</noscript>
</div>
<div id="side"><div id="detail"></div><h3>Correlazioni e sequenze</h3><div id="corr"></div><h3>Cronologia</h3><div id="timeline"></div><h3>Legenda</h3><div class="legend" id="legend"></div>
<p class="mut">Cerchio = IP, quadrato = utente, rombo = host, triangolo = file/processo, esagono = hash/dominio/URL/email. Il colore indica la gravita' massima dei rilevamenti collegati. Le frecce vanno dal processo padre al figlio (o dal processo all'IP con cui comunica). Trascina i nodi, scorri per ingrandire.</p></div>
<script type="application/json" id="data">__DATA__</script>
<script>
"use strict";
const DATA = JSON.parse(document.getElementById("data").textContent);
const SEV = ["info","low","medium","high","critical"];
const COLOR = {critical:"#7b1fa2", high:"#c0392b", medium:"#e67e22", low:"#2e86c1", info:"#6c757d"};
const TYPE_LABEL = {ip:"IP", user:"utente", host:"host", file:"file", process:"processo", hash:"hash", domain:"dominio", url:"URL", email:"email"};
const NS = "http://www.w3.org/2000/svg";
const $ = id => document.getElementById(id);
const el = (name, attrs, parent) => { const e = document.createElementNS(NS, name); for (const k in attrs||{}) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; };
const tx = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; return e; };
const rank = s => Math.max(0, SEV.indexOf(s));

function shapePath(type, r) {
  if (type === "ip") return `M ${-r} 0 a ${r} ${r} 0 1 0 ${2*r} 0 a ${r} ${r} 0 1 0 ${-2*r} 0`;
  if (type === "user") return `M ${-r} ${-r} H ${r} V ${r} H ${-r} Z`;
  if (type === "host") return `M 0 ${-1.3*r} L ${1.3*r} 0 L 0 ${1.3*r} L ${-1.3*r} 0 Z`;
  if (type === "file" || type === "process") return `M 0 ${-1.2*r} L ${1.2*r} ${r} L ${-1.2*r} ${r} Z`;
  const a = []; for (let i = 0; i < 6; i++) { const t = Math.PI/3*i; a.push((r*1.1*Math.cos(t)).toFixed(1)+" "+(r*1.1*Math.sin(t)).toFixed(1)); }
  return "M " + a.join(" L ") + " Z";
}

const nodes = DATA.nodes.map(n => Object.assign({}, n, {x:0, y:0, vx:0, vy:0}));
const byId = new Map(nodes.map(n => [n.id, n]));
const edges = DATA.edges.filter(e => byId.has(e.source) && byId.has(e.target)).map(e => Object.assign({}, e, {s: byId.get(e.source), t: byId.get(e.target)}));
const nbrs = new Map(nodes.map(n => [n.id, new Set()]));
edges.forEach(e => { nbrs.get(e.source).add(e.target); nbrs.get(e.target).add(e.source); });

const svg = $("svg"), vp = $("vp"), gE = $("edges"), gN = $("nodes");
let W = 800, H = 600, view = {x:0, y:0, k:1}, selected = null, alpha = 1;
const state = {minSev: 0, hidden: new Set(), q: "", multi: false};

function visible(n) {
  if (rank(n.severity) < state.minSev) return false;
  if (state.hidden.has(n.type)) return false;
  if (state.multi && (n.sources || 0) < 2) return false;
  if (state.q && !(n.value.toLowerCase().includes(state.q) || n.label.toLowerCase().includes(state.q))) return false;
  return true;
}
function radius(n) { return 7 + Math.min(10, Math.sqrt(n.degree || 0) * 2) + ((n.sources || 0) > 1 ? 3 : 0); }

function resize() { const b = $("stage").getBoundingClientRect(); W = b.width; H = b.height; svg.setAttribute("viewBox", `0 0 ${W} ${H}`); }
function layoutInit() {
  const R = Math.min(W, H) * 0.35;
  nodes.forEach((n, i) => { const a = i * 2.399963; const d = R * Math.sqrt((i + 1) / nodes.length); n.x = W/2 + Math.cos(a) * d; n.y = H/2 + Math.sin(a) * d; });
}
function tick() {
  const vis = nodes.filter(n => n.vis);
  const k = Math.sqrt((W * H) / Math.max(1, vis.length)) * 0.55;
  for (let i = 0; i < vis.length; i++) for (let j = i + 1; j < vis.length; j++) {
    const a = vis[i], b = vis[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx*dx + dy*dy;
    if (d2 < 0.01) { dx = Math.random() - .5; dy = Math.random() - .5; d2 = .5; }
    const d = Math.sqrt(d2), f = (k * k) / d2 * alpha; a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
  }
  edges.forEach(e => { if (!e.s.vis || !e.t.vis) return;
    const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, d = Math.sqrt(dx*dx + dy*dy) || 1, f = (d - k * .8) * 0.02 * alpha;
    e.s.vx += dx / d * f * d * .05; e.s.vy += dy / d * f * d * .05; e.t.vx -= dx / d * f * d * .05; e.t.vy -= dy / d * f * d * .05; });
  vis.forEach(n => { n.vx += (W/2 - n.x) * 0.003 * alpha; n.vy += (H/2 - n.y) * 0.003 * alpha;
    if (n.fixed) { n.vx = n.vy = 0; return; }
    n.x += Math.max(-30, Math.min(30, n.vx)); n.y += Math.max(-30, Math.min(30, n.vy)); n.vx *= .6; n.vy *= .6; });
  alpha = Math.max(0.02, alpha * 0.985);
}
function draw() {
  nodes.forEach(n => { if (n.g) { n.g.setAttribute("transform", `translate(${n.x.toFixed(1)},${n.y.toFixed(1)})`); n.g.style.display = n.vis ? "" : "none"; } });
  edges.forEach(e => { const show = e.s.vis && e.t.vis; e.l.style.display = show ? "" : "none";
    if (show) { const a = e.from === e.t.id ? e.t : e.s, b = a === e.s ? e.t : e.s;
      const mid = e.from ? ` L ${((a.x + b.x) / 2).toFixed(1)} ${((a.y + b.y) / 2).toFixed(1)}` : "";
      e.l.setAttribute("d", `M ${a.x.toFixed(1)} ${a.y.toFixed(1)}${mid} L ${b.x.toFixed(1)} ${b.y.toFixed(1)}`); } });
  vp.setAttribute("transform", `translate(${view.x},${view.y}) scale(${view.k})`);
}
function fit() {
  const v = nodes.filter(n => n.vis); if (!v.length) return;
  let x0 = 1e9, y0 = 1e9, x1 = -1e9, y1 = -1e9;
  v.forEach(n => { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); });
  const w = Math.max(60, x1 - x0), h = Math.max(60, y1 - y0);
  view.k = Math.max(.3, Math.min(1.3, 0.8 * Math.min(W / w, H / h)));
  view.x = W / 2 - (x0 + x1) / 2 * view.k; view.y = H / 2 - (y0 + y1) / 2 * view.k;
}
let running = false;
function run(n) { alpha = Math.max(alpha, n || .6); if (running) return; running = true;
  const step = () => { tick(); draw(); if (alpha > 0.03) requestAnimationFrame(step); else running = false; }; requestAnimationFrame(step); }

function build() {
  edges.forEach(e => { e.l = el("path", {"class": "edge", "stroke-width": Math.min(4, 1 + Math.log2(e.weight)), "stroke": rank(e.severity) >= 2 ? COLOR[e.severity] : ""}, gE);
    if (e.from) e.l.setAttribute("marker-mid", "url(#arr)");
    const t = el("title", {}, e.l); t.textContent = e.relations.join("\n"); });
  nodes.forEach(n => { n.g = el("g", {"class": "node"}, gN);
    const r = radius(n);
    el("path", {d: shapePath(n.type, r), fill: COLOR[n.severity], stroke: (n.sources || 0) > 1 ? "#ffd400" : "var(--bg)", "stroke-width": (n.sources || 0) > 1 ? 3 : 1.5}, n.g);
    const t = el("text", {"class": "lbl", x: r + 3, y: 3}, n.g); t.textContent = n.label;
    const tt = el("title", {}, n.g); tt.textContent = `${TYPE_LABEL[n.type] || n.type}: ${n.value}`;
    n.g.addEventListener("click", ev => { ev.stopPropagation(); select(n); });
    n.g.addEventListener("pointerdown", ev => startDrag(ev, n)); });
}
function startDrag(ev, n) { ev.stopPropagation(); n.fixed = true; n.g.setPointerCapture(ev.pointerId);
  const mv = e => { const b = svg.getBoundingClientRect(); n.x = (e.clientX - b.left - view.x) / view.k; n.y = (e.clientY - b.top - view.y) / view.k; run(.3); draw(); };
  const up = () => { n.fixed = false; n.g.removeEventListener("pointermove", mv); n.g.removeEventListener("pointerup", up); };
  n.g.addEventListener("pointermove", mv); n.g.addEventListener("pointerup", up); }
svg.addEventListener("pointerdown", ev => { const sx = ev.clientX - view.x, sy = ev.clientY - view.y; svg.style.cursor = "grabbing";
  const mv = e => { view.x = e.clientX - sx; view.y = e.clientY - sy; draw(); };
  const up = () => { svg.style.cursor = ""; window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up); };
  window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up); });
svg.addEventListener("click", () => select(null));
svg.addEventListener("wheel", ev => { ev.preventDefault(); const b = svg.getBoundingClientRect(); const mx = ev.clientX - b.left, my = ev.clientY - b.top;
  const f = ev.deltaY < 0 ? 1.12 : 1 / 1.12, nk = Math.max(.2, Math.min(5, view.k * f));
  view.x = mx - (mx - view.x) * (nk / view.k); view.y = my - (my - view.y) * (nk / view.k); view.k = nk; draw(); }, {passive: false});

function badge(sev) { const b = tx("span", sev, "badge"); b.style.background = COLOR[sev] || "#999"; return b; }
function select(n) {
  selected = n; const d = $("detail"); d.replaceChildren();
  nodes.forEach(m => m.g.classList.toggle("sel", m === n));
  const hood = n ? new Set([n.id, ...nbrs.get(n.id)]) : null;
  nodes.forEach(m => m.g.classList.toggle("dim", !!hood && !hood.has(m.id)));
  edges.forEach(e => e.l.classList.toggle("dim", !!n && e.source !== n.id && e.target !== n.id));
  if (!n) { d.appendChild(tx("p", "Seleziona un nodo per vedere i rilevamenti collegati.", "mut")); return; }
  d.appendChild(tx("h2", `${TYPE_LABEL[n.type] || n.type}: ${n.value}`));
  const row = document.createElement("div"); row.appendChild(badge(n.severity)); row.appendChild(tx("span", `${n.modules.join(", ")} · ${n.finding_count} rilevamenti · ${nbrs.get(n.id).size} collegamenti`, "mut")); d.appendChild(row);
  d.appendChild(tx("h3", "Rilevamenti"));
  n.findings.forEach(f => { const it = tx("div", "", "item"); it.appendChild(badge(f.severity)); it.appendChild(tx("span", `${f.module}: ${f.title}`)); d.appendChild(it); });
  d.appendChild(tx("h3", "Collegato a"));
  [...nbrs.get(n.id)].forEach(id => { const m = byId.get(id); const it = tx("div", "", "item click"); it.appendChild(badge(m.severity)); it.appendChild(tx("span", `${TYPE_LABEL[m.type] || m.type} ${m.label}`)); it.addEventListener("click", () => select(m)); d.appendChild(it); });
}
function renderCorr() {
  const c = $("corr"); c.replaceChildren();
  if (!DATA.correlations.length && !(DATA.sequences || []).length) c.appendChild(tx("p", "Nessuna entita' compare in piu' moduli con gravita' media o superiore.", "mut"));
  DATA.correlations.forEach(x => { const it = tx("div", "", "item click"); it.appendChild(badge(x.severity));
    it.appendChild(tx("span", `${TYPE_LABEL[x.type] || x.type} ${x.label} · ${x.modules.join(" + ")}`)); const n = byId.get(x.entity);
    if (n) it.addEventListener("click", () => select(n)); c.appendChild(it); });
}
function focusNode(ids) { const n = (ids || []).map(id => byId.get(id)).find(Boolean); if (n) select(n); }
function renderSeq() {
  const c = $("corr");
  (DATA.sequences || []).forEach(q => { const it = tx("div", "", "item click"); it.appendChild(badge(q.severity));
    it.appendChild(tx("span", `sequenza: ${q.phases.join(" → ")} (${q.start.slice(0, 16).replace("T", " ")}${q.hosts.length ? ", " + q.hosts.join(", ") : ""})`));
    it.title = q.steps.map(s => `${s.ts.slice(11, 19)} ${s.tactic}: ${s.title}`).join("\n");
    it.addEventListener("click", () => focusNode(q.entities)); c.appendChild(it); });
}
function renderTimeline() {
  const c = $("timeline"); c.replaceChildren();
  if (!(DATA.timeline || []).length) { c.appendChild(tx("p", "Nessun rilevamento con data e gravita' media o superiore.", "mut")); return; }
  DATA.timeline.slice(0, 80).forEach(t => { const it = tx("div", "", "item click"); it.appendChild(badge(t.severity));
    it.appendChild(tx("span", `${t.ts.slice(0, 19).replace("T", " ")} ${t.tactic ? "[" + t.tactic + "] " : ""}${t.module}: ${t.title}`));
    it.addEventListener("click", () => focusNode(t.nodes)); c.appendChild(it); });
}
function apply() { nodes.forEach(n => { n.vis = visible(n); });
  $("stats").textContent = `${nodes.filter(n => n.vis).length}/${DATA.stats.nodes_total} nodi · ${DATA.stats.edges} archi`; run(.5); draw(); }
function init() {
  const sel = $("sev"); SEV.forEach((s, i) => { const o = document.createElement("option"); o.value = i; o.textContent = s; sel.appendChild(o); });
  sel.addEventListener("change", () => { state.minSev = +sel.value; apply(); });
  const types = [...new Set(nodes.map(n => n.type))].sort(); const tb = $("types");
  types.forEach(t => { const l = document.createElement("label"); const c = document.createElement("input"); c.type = "checkbox"; c.checked = true;
    c.addEventListener("change", () => { if (c.checked) state.hidden.delete(t); else state.hidden.add(t); apply(); });
    l.appendChild(c); l.appendChild(document.createTextNode(" " + (TYPE_LABEL[t] || t))); tb.appendChild(l); tb.appendChild(document.createTextNode(" ")); });
  $("q").addEventListener("input", e => { state.q = e.target.value.trim().toLowerCase(); apply(); });
  $("multi").addEventListener("change", e => { state.multi = e.target.checked; apply(); });
  const lg = $("legend"); SEV.slice().reverse().forEach(s => { const sp = document.createElement("span"); sp.appendChild(badge(s)); lg.appendChild(sp); });
  renderCorr(); renderSeq(); renderTimeline(); build(); resize(); layoutInit(); select(null); nodes.forEach(n => n.vis = true);
  for (let i = 0; i < 250; i++) tick(); alpha = .05; fit(); apply(); draw();
}
window.addEventListener("resize", () => { resize(); draw(); });
init();
</script></body></html>
"""


def render_html(payload: Dict[str, Any]) -> str:
    from .graph import safe_json_for_html

    title = html.escape(str((payload.get("case") or {}).get("name") or "caso"))
    return PAGE.replace("__TITLE__", title).replace("__DATA__", safe_json_for_html(payload))

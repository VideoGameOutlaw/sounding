'use strict';
// Drawing for the sounding chart: SVG depth profile, chain of trust, and
// two Canvas 2D views (cache ageing, poisoning race).

const NS = 'http://www.w3.org/2000/svg';
const C = { ink: '#1f3044', faint: '#5e6f7c', red: '#a8321e', green: '#2f6b3d', amber: '#9a6a12',
  bands: ['#f3ead3', '#d6e6e4', '#b9d3d6', '#9fc0c8', '#86afbb', '#6f9eab'] };

function el(tag, attrs, parent, text) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;
  if (parent) parent.appendChild(e);
  return e;
}

function depthOf(zone) {
  if (!zone || zone === '.') return 0;
  return zone.replace(/\.$/, '').split('.').length;
}

// drawDepth plots each query as a sounding: a line dropped from the
// surface to the depth of the zone asked, labelled with its RTT the way a
// chart prints depths.
function drawDepth(svg, steps, reveal) {
  svg.innerHTML = '';
  const qs = steps.filter((s) => s.kind === 'query' || s.kind === 'cache' || s.kind === 'aggressive' || s.kind === 'stale');
  const zones = ['.'];
  for (const s of steps) if (s.zone && !zones.includes(s.zone)) zones.push(s.zone);
  const maxD = Math.max(2, ...zones.map(depthOf));
  const W = Math.max(340, Math.round(svg.clientWidth || svg.parentNode.clientWidth || 900)), top = 34, band = 64, H = top + (maxD + 1) * band + 20;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  for (let d = 0; d <= maxD; d++) {
    const y = top + d * band;
    el('rect', { x: 0, y, width: W, height: band, fill: C.bands[Math.min(d, C.bands.length - 1)] }, svg);
    // Contour line with soft wiggle, like a depth contour on a chart.
    let p = `M0 ${y}`;
    for (let x = 0; x + 30 <= W; x += 30) p += ` Q${x + 15} ${y + (d % 2 ? 3 : -3)} ${x + 30} ${y}`;
    el('path', { d: p, fill: 'none', stroke: C.ink, 'stroke-opacity': 0.25, 'stroke-dasharray': d ? '6 4' : '' }, svg);
    const names = zones.filter((z) => depthOf(z) === d).map((z) => (z === '.' ? 'root .' : z)).join('  ');
    el('text', { x: 8, y: y + 20, fill: C.ink, 'font-style': 'italic', 'font-size': 15, 'font-family': 'var(--serif)' }, svg, names || (d === 0 ? 'root' : ''));
  }
  el('text', { x: W - 8, y: 22, 'text-anchor': 'end', fill: C.faint, 'font-size': 14, 'font-style': 'italic' }, svg, 'soundings in milliseconds');
  if (!qs.length) {
    el('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', fill: C.faint, 'font-size': 18 }, svg, 'No soundings yet');
    return;
  }
  const left = W < 600 ? 60 : 120, n = qs.length, step = (W - left - 10) / Math.max(1, n);
  let prev = [left - 10, top];
  qs.slice(0, reveal === undefined ? n : reveal).forEach((s, i) => {
    const idx = steps.indexOf(s);
    const reply = steps.slice(idx + 1).find((x) => x.kind !== 'query' && x.kind !== 'spoof') || {};
    const bad = ['lame', 'timeout'].includes(reply.kind) || /bogus|fail/i.test(reply.note || '');
    const d = s.kind === 'query' ? depthOf(s.zone) : 0;
    const x = left + i * step + step / 2, y = top + d * band + band * 0.55;
    el('path', { d: `M${prev[0]} ${prev[1]} L${x} ${top}`, stroke: C.faint, 'stroke-width': 1, fill: 'none', 'stroke-dasharray': '2 3' }, svg);
    el('line', { x1: x, y1: top, x2: x, y2: y, stroke: bad ? C.red : C.ink, 'stroke-width': 2 }, svg);
    el('circle', { cx: x, cy: y, r: 11, fill: bad ? C.red : (s.kind === 'query' ? C.ink : C.green) }, svg);
    el('text', { x, y: y + 5, 'text-anchor': 'middle', fill: '#f3ead3', 'font-size': 13, 'font-weight': 600 }, svg, String(i + 1));
    const depth = reply.rtt ? Math.round(reply.rtt) : (s.kind === 'query' ? '?' : '0');
    el('text', { x, y: y + 30, 'text-anchor': 'middle', fill: bad ? C.red : C.ink, 'font-size': 16, 'font-style': 'italic' }, svg, String(depth));
    prev = [x, top];
  });
}

// drawTrust lays the chain of trust out as links hanging from the anchor.
function drawTrust(svg, chain) {
  svg.innerHTML = '';
  const W = Math.max(320, Math.min(700, Math.round(svg.clientWidth || svg.parentNode.clientWidth || 600))), rowH = 74, H = 50 + Math.max(1, chain.length) * rowH;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  el('rect', { x: 0, y: 0, width: W, height: H, fill: C.bands[1] }, svg);
  el('rect', { x: W / 2 - 90, y: 8, width: 180, height: 30, fill: C.ink }, svg);
  el('text', { x: W / 2, y: 28, 'text-anchor': 'middle', fill: '#f3ead3', 'font-size': 15 }, svg, 'Trust anchor (root DS)');
  let broken = false;
  chain.forEach((l, i) => {
    const y = 50 + i * rowH;
    const bad = l.status === 'bogus', weak = l.status !== 'secure';
    const col = bad ? C.red : (weak ? C.amber : C.green);
    el('line', { x1: W / 2, y1: y - 12, x2: W / 2, y2: y + 6, stroke: broken ? C.faint : col, 'stroke-width': 4, 'stroke-dasharray': weak ? '6 5' : '' }, svg);
    const g = el('g', { 'data-status': l.status }, svg);
    el('rect', { x: 16, y: y + 6, width: W - 32, height: rowH - 22, fill: '#fffaf0', stroke: col, 'stroke-width': bad ? 4 : 2 }, g);
    el('text', { x: 28, y: y + 28, fill: C.ink, 'font-size': 17, 'font-weight': 600 }, g, l.zone);
    el('text', { x: W - 28, y: y + 28, 'text-anchor': 'end', fill: col, 'font-size': 15, 'font-style': 'italic' }, g, l.status);
    const tags = `DS ${l.ds && l.ds.length ? l.ds.join(', ') : 'none'}   keys ${l.keys && l.keys.length ? l.keys.join(', ') : 'none'}`;
    el('text', { x: 28, y: y + 46, fill: C.faint, 'font-size': 13 }, g, tags);
    if (bad) broken = true;
  });
  if (!chain.length) el('text', { x: W / 2, y: 70, 'text-anchor': 'middle', fill: C.faint }, svg, 'No chain yet');
}

function fitCanvas(cv, h) {
  const w = Math.max(280, Math.round(cv.clientWidth || cv.parentNode.clientWidth || 600));
  const r = window.devicePixelRatio || 1;
  cv.width = Math.round(w * r); cv.height = Math.round(h * r);
  cv.style.height = h + 'px';
  const g = cv.getContext('2d');
  g.setTransform(r, 0, 0, r, 0, 0);
  return [g, w, h];
}

// drawCache shows each entry as a bar draining towards zero TTL.
function drawCache(cv, rows) {
  const shown = rows.slice(0, 14);
  const [g, w, h] = fitCanvas(cv, Math.max(120, 28 + shown.length * 22));
  g.fillStyle = C.bands[1]; g.fillRect(0, 0, w, h);
  g.font = 'italic 13px Georgia, serif'; g.fillStyle = C.faint;
  g.fillText('remaining TTL', 8, 16);
  if (!shown.length) { g.fillText('cache is empty', 8, 50); return; }
  shown.forEach((r, i) => {
    const y = 26 + i * 22, frac = r.orig ? r.ttl / r.orig : 0;
    const lw = Math.min(190, w * 0.45);
    g.fillStyle = C.bands[3]; g.fillRect(lw, y, w - lw - 8, 14);
    g.fillStyle = r.kind === 'positive' ? (r.status === 'secure' ? C.green : C.ink) : C.red;
    if (r.ttl === 0) g.fillStyle = C.faint;
    g.fillRect(lw, y, Math.max(2, (w - lw - 8) * frac), 14);
    g.fillStyle = C.ink; g.font = '12px Menlo, monospace';
    const label = `${r.name} ${r.type}`;
    g.fillText(label.length > lw / 7.4 ? label.slice(0, Math.floor(lw / 7.4) - 1) + '…' : label, 4, y + 11);
    g.fillStyle = '#fffaf0'; g.fillText(`${r.ttl}s`, lw + 4, y + 11);
  });
}

// drawRace animates one campaign summary: forged packets (dots) swarm
// the resolver; the genuine reply crosses from the server.
function drawRace(cv, res, t) {
  const [g, w, h] = fitCanvas(cv, 220);
  g.fillStyle = C.bands[2]; g.fillRect(0, 0, w, h);
  g.strokeStyle = 'rgba(31,48,68,.25)';
  for (let y = 30; y < h; y += 30) { g.beginPath(); g.moveTo(0, y); g.bezierCurveTo(w / 3, y + 8, 2 * w / 3, y - 8, w, y); g.stroke(); }
  const rx = 50, sx = w - 50, cy = h / 2;
  g.fillStyle = C.ink; g.fillRect(rx - 26, cy - 22, 52, 44); g.fillRect(sx - 26, cy - 22, 52, 44);
  g.fillStyle = '#f3ead3'; g.font = '12px Georgia, serif'; g.textAlign = 'center';
  g.fillText('resolver', rx, cy + 4); g.fillText('bank ns', sx, cy + 4);
  g.textAlign = 'left';
  if (!res) { g.fillStyle = C.ink; g.fillText('Run a campaign to watch the race', w / 2 - 90, 20); return; }
  const p = Math.min(1, t);
  // Forged packets: a deterministic swarm from the attacker above.
  for (let i = 0; i < 90; i++) {
    const a = ((i * 97) % 360) * Math.PI / 180, lag = (i % 9) / 12;
    const q = Math.max(0, Math.min(1, (p - lag * 0.4) * 1.6));
    const x0 = w / 2 + Math.cos(a) * w * 0.3, y0 = 10 + (i % 5) * 8;
    const x = x0 + (rx + 30 - x0) * q, y = y0 + (cy - y0) * q + Math.sin(i + p * 9) * 4;
    g.fillStyle = q >= 1 ? 'rgba(168,50,30,.35)' : C.red;
    g.beginPath(); g.arc(x, y, 3, 0, 7); g.fill();
  }
  const gx = sx - 30 - (sx - rx - 60) * p;
  g.fillStyle = C.green; g.beginPath(); g.arc(gx, cy + 34, 6, 0, 7); g.fill();
  g.fillStyle = C.ink; g.font = '13px Georgia, serif';
  g.fillText(`${res.won} of ${res.races} races lost to the forger`, 12, h - 12);
}

window.chart = { drawDepth, drawTrust, drawCache, drawRace };

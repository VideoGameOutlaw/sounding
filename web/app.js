'use strict';
// Page logic: loads the Go lab, wires the controls, keeps the views fresh.

const $ = (id) => document.getElementById(id);
const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
let last = null, presets = [], raceRes = null, cacheRows = [];

function opts() {
  return JSON.stringify({ qmin: $('o-qmin').checked, x20: $('o-x20').checked, aggressive: $('o-aggr').checked, stale: $('o-stale').checked });
}

function verdict(r) {
  const cls = r.rcode === 'SERVFAIL' && r.status !== 'bogus' ? 'servfail' : r.status;
  const v = $('verdict');
  v.innerHTML = '';
  const b = document.createElement('span');
  b.className = cls;
  b.textContent = `${r.rcode} · ${r.status}${r.stale ? ' · stale' : ''}`;
  v.append(b, document.createTextNode(` after ${r.queries} queries. ${r.answer && r.answer.length ? r.answer.join('  ') : ''}`));
  v.dataset.status = r.status;
  v.dataset.rcode = r.rcode;
}

function renderLog(steps) {
  const ol = $('log');
  ol.innerHTML = '';
  steps.forEach((s, i) => {
    const li = document.createElement('li');
    li.className = 'k-' + s.kind;
    const at = document.createElement('span');
    at.className = 'at';
    at.textContent = s.at.toFixed(1) + ' ms';
    let txt;
    const host = s.host ? `${s.host} ` : '';
    const what = s.kind === 'query' ? `ask ${host}${s.qname} ${s.qtype}` : s.kind === 'answer' ? `reply from ${host}(${s.rtt.toFixed(1)} ms): ${s.note}` : `${s.kind}: ${s.note}`;
    if (s.packet) {
      txt = document.createElement('button');
      txt.type = 'button';
      txt.addEventListener('click', () => { $('packet').textContent = `; step ${i + 1}, ${s.bytes} bytes on the wire\n` + s.packet; });
    } else {
      txt = document.createElement('span');
    }
    txt.classList.add('txt');
    txt.textContent = what;
    li.append(at, txt);
    ol.append(li);
  });
}

function renderTrust(chain) {
  chart.drawTrust($('trust'), chain);
  const ul = $('trustlist');
  ul.innerHTML = '';
  for (const l of chain) {
    const li = document.createElement('li');
    if (l.status === 'bogus') li.className = 'bad';
    li.textContent = `${l.zone}: ${l.status}${l.reason ? ' (' + l.reason + ')' : ''}`;
    ul.append(li);
  }
}

function renderCache(rows, clock) {
  cacheRows = rows || [];
  chart.drawCache($('cache'), cacheRows);
  $('clock').textContent = `Virtual clock: +${Math.round(clock)} s, ${cacheRows.length} entries`;
  const ul = $('cachelist');
  ul.innerHTML = '';
  for (const r of cacheRows.slice(0, 14)) {
    const li = document.createElement('li');
    li.textContent = `${r.name} ${r.type} ${r.kind} ${r.ttl}/${r.orig} s ${r.status}${r.data ? ' ' + r.data : ''}`;
    ul.append(li);
  }
}

function sound() {
  const r = JSON.parse(sounding.resolve($('qname').value, $('qtype').value, opts()));
  if (r.error) { $('verdict').textContent = 'Cannot read that name: ' + r.error; return; }
  last = r;
  verdict(r);
  renderLog(r.steps || []);
  renderTrust(r.chain || []);
  renderCache(r.cache, r.clock);
  const first = (r.steps || []).find((s) => s.packet);
  $('packet').textContent = first ? `; step ${r.steps.indexOf(first) + 1}, ${first.bytes} bytes on the wire\n${first.packet}` : 'No packets: answered from the cache.';
  const n = (r.steps || []).filter((s) => ['query', 'cache', 'aggressive', 'stale'].includes(s.kind)).length;
  if (reduced || n < 2) { chart.drawDepth($('chart'), r.steps || []); return; }
  let k = 1;
  const tick = () => { chart.drawDepth($('chart'), r.steps, k); if (k++ < n) setTimeout(tick, 220); };
  tick();
}

function runRace() {
  const btn = $('race');
  btn.disabled = true;
  $('raceout').textContent = 'Racing…';
  setTimeout(() => {
    raceRes = JSON.parse(sounding.attack($('d-port').checked, $('d-x20').checked, 400, +$('guesses').value, Date.now() % 100000));
    const pct = (100 * raceRes.won / raceRes.races).toFixed(2);
    $('raceout').textContent = `${raceRes.label}: attacker won ${raceRes.won} of ${raceRes.races} races (${pct}%), ${raceRes.forged.toLocaleString()} forged datagrams, ${raceRes.rejected.toLocaleString()} rejected. Expected wins per race: ${raceRes.theory.toPrecision(3)}.`;
    $('raceout').dataset.won = raceRes.won;
    btn.disabled = false;
    const t0 = performance.now();
    const frame = (t) => { const p = (t - t0) / 1400; chart.drawRace($('racer'), raceRes, reduced ? 1 : p); if (p < 1 && !reduced) requestAnimationFrame(frame); };
    requestAnimationFrame(frame);
  }, 20);
}

function wire() {
  presets = JSON.parse(sounding.scenarios());
  const sel = $('preset');
  for (const p of presets) {
    const o = document.createElement('option');
    o.value = p.name + ' ' + p.type;
    o.textContent = `${p.title}: ${p.name}`;
    sel.append(o);
  }
  sel.addEventListener('change', () => {
    const p = presets.find((x) => x.name + ' ' + x.type === sel.value);
    if (!p) return;
    $('qname').value = p.name.replace(/\.$/, '');
    $('qtype').value = p.type;
    $('about').textContent = `${p.about} Expected: ${p.expect}.`;
    sound();
  });
  $('ask').addEventListener('submit', (e) => { e.preventDefault(); sound(); });
  $('t60').addEventListener('click', () => { const r = JSON.parse(sounding.advance(60)); renderCache(r.cache, r.clock); });
  $('t1h').addEventListener('click', () => { const r = JSON.parse(sounding.advance(3600)); renderCache(r.cache, r.clock); });
  $('cut').addEventListener('click', () => {
    const on = $('cut').getAttribute('aria-pressed') !== 'true';
    $('cut').setAttribute('aria-pressed', String(on));
    $('cut').textContent = on ? 'Reconnect example.com' : 'Cut off example.com';
    sounding.setDown('example.com.', on);
  });
  $('race').addEventListener('click', runRace);
  let rz;
  window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { chart.drawCache($('cache'), cacheRows); chart.drawRace($('racer'), raceRes, 1); if (last) { chart.drawDepth($('chart'), last.steps || []); renderTrust(last.chain || []); } }, 120); });
  chart.drawRace($('racer'), null, 0);
  sound();
  document.documentElement.dataset.ready = 'yes';
}

window.addEventListener('sounding-ready', wire);
const go = new Go();
WebAssembly.instantiateStreaming(fetch('sounding.wasm'), go.importObject)
  .then((r) => go.run(r.instance))
  .catch((e) => { $('verdict').textContent = 'The lab failed to load: ' + e; });

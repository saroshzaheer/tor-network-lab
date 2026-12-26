'use strict';
(() => {
  /* ================================================================ helpers */
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const C = { cyan: '#00f0ff', mag: '#ff2bd6', lime: '#7cff6b', amber: '#ffb800', red: '#ff3860', violet: '#8b5cff', dim: '#7d8bb0', txt: '#dce6ff', panel: '#060a16', grid: 'rgba(120,160,255,.14)' };
  function refreshColors() {
    const cs = getComputedStyle(document.documentElement);
    for (const k of ['cyan', 'mag', 'lime', 'amber', 'red', 'violet', 'dim', 'txt']) { const v = cs.getPropertyValue('--' + k).trim(); if (v) C[k] = v; }
    C.panel = cs.getPropertyValue('--bg2').trim() || C.panel; C.grid = cs.getPropertyValue('--line').trim() || C.grid;
  }
  const pct = (v, d = 1) => (v * 100).toFixed(d) + '%';
  const FONT = '600 11px ui-monospace,Menlo,Consolas,monospace';

  function el(tag, props = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else e.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c != null) e.append(c);
    return e;
  }
  async function api(path, body) {
    const opt = body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
    const r = await fetch(path, opt);
    const j = await r.json().catch(() => ({ error: 'invalid server response' }));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  const lab = (name, body) => api('/api/lab/' + name, body || {});
  let toastT = 0;
  function toast(msg) {
    const t = $('#toast'); t.textContent = msg; t.hidden = false;
    clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; }, 6000);
  }
  function fit(c) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (!c.dataset.h) c.dataset.h = c.getAttribute('height');
    const w = c.clientWidth || 600, h = +c.dataset.h;
    if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) { c.width = Math.round(w * dpr); c.height = Math.round(h * dpr); }
    c.style.height = h + 'px';
    const x = c.getContext('2d'); x.setTransform(dpr, 0, 0, dpr, 0, 0); x.clearRect(0, 0, w, h);
    return { x, w, h };
  }
  function glowLine(x, pts, color, width = 2.2, blur = 12) {
    x.save(); x.strokeStyle = color; x.lineWidth = width; x.shadowColor = color; x.shadowBlur = blur; x.lineJoin = 'round';
    x.beginPath(); pts.forEach(([a, b], i) => (i ? x.lineTo(a, b) : x.moveTo(a, b))); x.stroke(); x.restore();
  }
  function tween(ms, fn) {
    return new Promise((res) => {
      const t0 = performance.now();
      const step = (t) => { const k = Math.min(1, (t - t0) / ms); fn(k); k < 1 ? requestAnimationFrame(step) : res(); };
      requestAnimationFrame(step);
    });
  }
  const ease = (k) => (k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2);
  async function typeInto(node, parts, speed = 14) {
    node.textContent = '';
    for (const [text, cls] of parts) {
      const s = el('span', cls ? { class: cls } : {}); node.append(s);
      for (const ch of text) { s.textContent += ch; if (speed) await sleep(speed); }
    }
  }
  function busy(btn, on) { if (btn) btn.disabled = on; }
  function setSrc(id, live, text) { const s = $('#' + id); if (!s) return; s.className = 'src ' + (live ? 'live' : 'model'); s.textContent = text; }

  /* ================================================================ themes + background fx */
  const THEMES = [
    { id: 'sky', name: 'Sky Academy', style: 'comic', fx: 'clouds', sw: ['#0a8cff', '#ff4d9d'] },
    { id: 'sakura', name: 'Sakura Dawn', style: 'comic', fx: 'petals', sw: ['#ff4d9d', '#7a5cff'] },
    { id: 'pastel', name: 'Magical Pastel', style: 'comic', fx: 'sparkle', sw: ['#14b8c4', '#ff6fb5'] },
    { id: 'neon', name: 'Neon Tokyo', style: 'glow', fx: 'network', sw: ['#00f0ff', '#ff2bd6'] },
    { id: 'blaze', name: 'Shonen Blaze', style: 'glow', fx: 'embers', sw: ['#ffb200', '#ff4d2e'] },
    { id: 'kitsune', name: 'Kitsune Night', style: 'glow', fx: 'stars', sw: ['#ffcc4d', '#ff4d6d'] },
  ];
  const FX = { mode: 'clouds', parts: [], W: 0, H: 0 };
  function fxInit() {
    const c = $('#bg'); FX.W = c.width = innerWidth; FX.H = c.height = innerHeight; const n = FX.mode === 'network' ? 64 : 46; FX.parts = [];
    for (let i = 0; i < n; i++) FX.parts.push({ x: Math.random() * FX.W, y: Math.random() * FX.H, r: Math.random(), vx: (Math.random() - .5) * .3, vy: (Math.random() - .5) * .3, ph: Math.random() * 6.28, hue: Math.random() });
  }
  (function fxLoop() {
    const c = $('#bg'), x = c.getContext('2d'), { W, H, parts: P } = FX, t = performance.now() / 1000, m = FX.mode;
    x.clearRect(0, 0, W, H);
    const rg = (px, py, col, a) => { const g = x.createRadialGradient(px, py, 0, px, py, H * .9); g.addColorStop(0, col); g.addColorStop(1, col + '00'); x.globalAlpha = a; x.fillStyle = g; x.fillRect(0, 0, W, H); x.globalAlpha = 1; };
    if (m === 'network') { rg(W * .75, H * .1, C.violet, .16);
      for (const n of P) { n.x += n.vx; n.y += n.vy; if (n.x < 0 || n.x > W) n.vx *= -1; if (n.y < 0 || n.y > H) n.vy *= -1; }
      for (let i = 0; i < P.length; i++) for (let j = i + 1; j < P.length; j++) { const a = P[i], b = P[j], d = Math.hypot(a.x - b.x, a.y - b.y); if (d < 170) { x.globalAlpha = .18 * (1 - d / 170); x.strokeStyle = C.cyan; x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke(); } }
      x.globalAlpha = .6; x.fillStyle = C.cyan; for (const n of P) { x.beginPath(); x.arc(n.x, n.y, 1.6, 0, 7); x.fill(); } x.globalAlpha = 1;
    } else if (m === 'petals') { rg(W * .2, H * .1, C.cyan, .12);
      for (const p of P) { p.y += .5 + p.r * .9; p.x += Math.sin(t + p.ph) * .6 + .25; p.ph += .01; if (p.y > H + 20) { p.y = -20; p.x = Math.random() * W; } if (p.x > W + 20) p.x = -20;
        x.save(); x.translate(p.x, p.y); x.rotate(t * .8 + p.ph); x.fillStyle = p.hue > .5 ? '#ffb3d1' : '#ff8fb8'; x.globalAlpha = .75; x.beginPath(); x.ellipse(0, 0, 7 + p.r * 5, 4 + p.r * 3, 0, 0, 7); x.fill(); x.restore(); }
    } else if (m === 'clouds') { rg(W * .8, 0, '#ffffff', .8);
      for (const p of P) { p.x += .12 + p.r * .25; if (p.x > W + 140) p.x = -140; if (p.r > .72) { const yy = p.y + Math.sin(t + p.ph) * 6; x.globalAlpha = .55; x.fillStyle = '#fff'; x.beginPath(); x.ellipse(p.x, yy, 70 * p.r, 20 * p.r, 0, 0, 7); x.ellipse(p.x + 30 * p.r, yy - 12 * p.r, 40 * p.r, 20 * p.r, 0, 0, 7); x.fill(); x.globalAlpha = 1; }
        else { const a = .4 + .6 * Math.abs(Math.sin(t * 1.5 + p.ph)); x.globalAlpha = a; x.fillStyle = p.hue > .5 ? C.mag : C.cyan; x.save(); x.translate(p.x, p.y); x.rotate(.78); x.fillRect(-1, -6 * p.r - 2, 2, 12 * p.r + 4); x.fillRect(-6 * p.r - 2, -1, 12 * p.r + 4, 2); x.restore(); x.globalAlpha = 1; } }
    } else if (m === 'sparkle') { rg(W * .5, H * .2, C.mag, .1);
      for (const p of P) { p.y -= .15 + p.r * .3; p.x += Math.sin(t * .6 + p.ph) * .3; if (p.y < -10) { p.y = H + 10; p.x = Math.random() * W; } const a = .35 + .65 * Math.abs(Math.sin(t * 2 + p.ph));
        x.globalAlpha = a; x.fillStyle = [C.cyan, C.mag, C.violet, C.amber][Math.floor(p.hue * 4) % 4]; x.save(); x.translate(p.x, p.y); x.beginPath(); const R = 4 + p.r * 7; x.moveTo(0, -R); x.quadraticCurveTo(0, 0, R, 0); x.quadraticCurveTo(0, 0, 0, R); x.quadraticCurveTo(0, 0, -R, 0); x.quadraticCurveTo(0, 0, 0, -R); x.fill(); x.restore(); x.globalAlpha = 1; }
    } else if (m === 'embers') { rg(W * .5, H, C.mag, .25);
      for (const p of P) { p.y -= .6 + p.r * 1.4; p.x += Math.sin(t * 2 + p.ph) * .5; if (p.y < -10) { p.y = H + 10; p.x = Math.random() * W; } x.globalAlpha = .35 + .5 * p.r; x.fillStyle = p.hue > .5 ? C.amber : C.mag; x.shadowColor = x.fillStyle; x.shadowBlur = 10; x.beginPath(); x.arc(p.x, p.y, 1.5 + p.r * 2.5, 0, 7); x.fill(); x.shadowBlur = 0; x.globalAlpha = 1; }
    } else if (m === 'stars') { rg(W * .8, H * .1, C.violet, .25);
      for (const p of P) { const a = .25 + .75 * Math.abs(Math.sin(t * 1.2 + p.ph)); x.globalAlpha = a; x.fillStyle = p.hue > .6 ? C.cyan : '#fff'; x.beginPath(); x.arc(p.x, p.y, .8 + p.r * 1.8, 0, 7); x.fill(); x.globalAlpha = 1; }
      const k = (t * .16) % 1; if (k < .28) { const sx = W * (1.05 - k * 3.2), sy = H * (.05 + k * 1.6); x.strokeStyle = '#fff'; x.lineWidth = 2; x.globalAlpha = 1 - k * 3.2; x.beginPath(); x.moveTo(sx, sy); x.lineTo(sx + 90, sy - 45); x.stroke(); x.globalAlpha = 1; }
    }
    requestAnimationFrame(fxLoop);
  })();
  function applyTheme(id, announce) {
    const th = THEMES.find((t) => t.id === id) || THEMES[0], r = document.documentElement;
    r.dataset.theme = th.id; r.dataset.style = th.style; FX.mode = th.fx; refreshColors(); fxInit();
    try { localStorage.setItem('onionlab-theme', th.id); } catch { /* storage unavailable */ }
    $$('#themes button').forEach((b) => b.classList.toggle('on', b.dataset.id === th.id));
    if (typeof redrawAll === 'function') redrawAll();
    if (announce) mascot(`Theme: ${th.name}!`);
  }
  function buildThemes() {
    const box = $('#themes'); THEMES.forEach((t) => { const b = el('button', { 'data-id': t.id, title: t.name, 'aria-label': t.name }); b.style.background = `linear-gradient(135deg,${t.sw[0]} 50%,${t.sw[1]} 50%)`; b.addEventListener('click', () => applyTheme(t.id, true)); box.append(b); });
    let saved = null; try { saved = localStorage.getItem('onionlab-theme'); } catch { /* ignore */ }
    const q = new URLSearchParams(location.search).get('theme'); applyTheme(q || saved || 'sky', false);
  }
  addEventListener('resize', fxInit);

  /* ================================================================ mascot */
  let mascotT = 0;
  function mascot(text, ms = 4200) { const b = $('#m-say'); if (!b) return; b.textContent = text; b.classList.add('show'); clearTimeout(mascotT); mascotT = setTimeout(() => b.classList.remove('show'), ms); }
  function sfx(word, x = innerWidth * (.3 + Math.random() * .4), y = innerHeight * (.25 + Math.random() * .3)) { const e = el('div', { class: 'sfx', text: word }); e.style.left = x + 'px'; e.style.top = y + 'px'; document.body.append(e); setTimeout(() => e.remove(), 1000); }

  /* ================================================================ charts */
  function lineChart(c, xs, series, o = {}) {
    const { x, w, h } = fit(c); const L = 46, R = 14, T = 14, B = 28, pw = w - L - R, ph = h - T - B;
    const xmin = xs[0], xmax = xs[xs.length - 1], ymin = o.ymin ?? 0, ymax = o.ymax ?? 1;
    const X = (v) => L + ((v - xmin) / ((xmax - xmin) || 1)) * pw, Y = (v) => T + ph - ((v - ymin) / ((ymax - ymin) || 1)) * ph;
    x.font = FONT; x.fillStyle = C.dim; x.strokeStyle = C.grid; x.lineWidth = 1;
    for (let i = 0; i <= 4; i++) { const v = ymin + ((ymax - ymin) * i) / 4, yy = Y(v); x.beginPath(); x.moveTo(L, yy); x.lineTo(w - R, yy); x.stroke();
      x.textAlign = 'right'; x.fillText(o.fmtY ? o.fmtY(v) : v.toFixed(1), L - 6, yy + 4); }
    x.textAlign = 'center'; for (let i = 0; i <= 4; i++) { const v = xmin + ((xmax - xmin) * i) / 4; x.fillText(Math.round(v) + (o.xunit || ''), X(v), h - 8); }
    if (o.band) { x.fillStyle = 'rgba(255,56,96,.08)'; x.fillRect(X(o.band[0]), T, X(o.band[1]) - X(o.band[0]), ph); x.fillStyle = C.red; x.textAlign = 'left'; x.fillText('ATTACK', X(o.band[0]) + 6, T + 12); }
    for (const s of series) {
      const n = o.upto == null ? s.ys.length : Math.min(s.ys.length, o.upto); if (n < 2) continue;
      const pts = []; for (let i = 0; i < n; i++) pts.push([X(xs[i]), Y(s.ys[i] * (s.scale || 1))]);
      if (s.fill) { x.save(); x.beginPath(); pts.forEach(([a, b], i) => (i ? x.lineTo(a, b) : x.moveTo(a, b))); x.lineTo(pts[pts.length - 1][0], Y(ymin)); x.lineTo(pts[0][0], Y(ymin)); x.closePath();
        const g = x.createLinearGradient(0, T, 0, T + ph); g.addColorStop(0, s.color + '55'); g.addColorStop(1, s.color + '00'); x.fillStyle = g; x.fill(); x.restore(); }
      glowLine(x, pts, s.color, s.width || 2.2, 10);
      if (s.end !== false) { const [a, b] = pts[pts.length - 1]; x.fillStyle = s.color; x.shadowColor = s.color; x.shadowBlur = 14; x.beginPath(); x.arc(a, b, 4, 0, 7); x.fill(); x.shadowBlur = 0; }
    }
  }

  /* ================================================================ module registry + board */
  const done = new Set();
  const MODS = {};
  const BOARD = [
    ['F1', 'Guard Monte Carlo', 'guard', 'Random vs sticky entry guards over a year', 'Sticky guard pinned on disk (`--guard-file`)'],
    ['F2', 'Website-fingerprinting lab', 'wf', 'Encrypted pages still have a traffic shape', 'kNN attacker + 9 defences with real cost'],
    ['F3', 'Flood vs Proof-of-Work', 'pow', 'Hidden services can be DoSed by anyone', 'Hashcash puzzle + adaptive difficulty'],
    ['F4', 'Live packet journey', 'journey', 'Layered encryption is invisible', 'Real AES-CTR layers peeled hop by hop'],
    ['F5', '"Human mistake" scene', 'human', 'Users type secrets into plain HTTP', 'Live evil exit captures alice / lab-secret'],
    ['F6', 'Auto cinematic demo', 'cine', 'Hard to present a lab', 'One click, narrated, every scene live'],
    ['P1', 'End-to-end timing attack', 'timing', 'Burst patterns link user ↔ site', 'Sticky guards, padding + delay, measured cost'],
    ['P2', 'Evil exit relay', 'badexit', 'Exit can rewrite plain HTTP', 'Bad-exit scanner + `--https-only` + blacklist'],
    ['P3', 'Human error', 'opsec', 'Credentials over HTTP, real IP in headers', 'Client opsec firewall (warn / block)'],
    ['P4', 'Apps outside Tor / browser exploit', 'leak', 'Anything skipping the proxy shows your IP', 'SOCKS5 front door + uniform fingerprints'],
    ['F9', 'Real Tor vs OnionSim', 'ab', 'Is the simulator realistic?', 'Same client and sites on Chutney and OnionSim'],
    ['F8', 'Packet Walk + Wireshark', 'walk', 'See what every hop can read', 'Step the packet yourself, upload or download a file, inspect each frame'],
    ['F7', 'Red-Team Arena', 'arena', 'Which relays does an adversary need?', 'Budgeted attacker vs defender on real path selection'],
    ['P5', 'Website fingerprinting', 'wf', 'Observer guesses your page', 'Bucket / constant-rate defence, honestly priced'],
  ];
  function buildBoard() {
    const b = $('#board'); b.textContent = '';
    for (const [id, title, mod, prob, fix] of BOARD) {
      const card = el('div', { class: 'bcard', 'data-id': id, 'data-mod': mod, tabindex: '0' },
        el('div', { class: 'st', text: 'NOT RUN' }),
        el('div', { class: 't' }, el('span', { class: 'pill' + (id[0] === 'P' ? ' p5' : ''), text: id }), el('span', { text: title })),
        el('div', { class: 'p' }, el('b', { text: 'Gap  ' }), prob), el('div', { class: 's' }, el('b', { text: 'Fix  ' }), fix.replace(/`/g, '')));
      card.addEventListener('click', () => (mod === 'cine' ? startCine() : focusMod(mod, true)));
      b.append(card);
    }
  }
  function markDone(mod) {
    done.add(mod);
    $$('#board .bcard').forEach((c) => { if (done.has(c.dataset.mod)) { c.classList.add('done'); $('.st', c).textContent = '✔ VERIFIED'; } });
  }
  function focusMod(mod, run) {
    const m = MODS[mod]; if (!m) return;
    const node = $('#' + m.card); $$('.card.focus').forEach((c) => c.classList.remove('focus'));
    node.scrollIntoView({ behavior: 'smooth', block: 'center' }); node.classList.add('focus');
    if (run) m.run().catch((e) => toast(e.message));
  }

  /* ================================================================ 1 · packet journey */
  const J = { path: null, hops: 3, layers: 3, pos: 0, burst: [], know: [], msg: '', busy: false };
  const PAL = [C.cyan, C.violet, C.mag, C.amber, C.lime, C.red];
  const colOf = (i) => PAL[i % PAL.length];
  const roleOf = (i, hops) => (i === 0 ? 'CLIENT' : i === hops ? 'EXIT' : i === hops + 1 ? 'WEB' : i === 1 ? 'GUARD' : 'MIDDLE');
  const knowOf = (i, hops) => (i === 0 ? ['you', 'knows everything'] : i === 1 ? ['knows: your IP', 'not the destination'] : i === hops ? ['knows: the site', 'not your IP']
    : i === hops + 1 ? ['the website', 'sees only the exit'] : ['knows: neither end', 'only its two neighbours']);
  function drawJourney() {
    const c = $('#j-canvas'); const { x, w, h } = fit(c); const N = J.hops + 2;
    const xs = Array.from({ length: N }, (_, i) => 96 + (i * (w - 192)) / (N - 1)), y = h * .46;
    x.font = FONT; x.textAlign = 'center';
    glowLine(x, [[xs[0], y], [xs[N - 1], y]], C.grid, 2, 0);
    const names = J.path || ['CLIENT', ...Array(J.hops).fill('?'), 'WEB'];
    xs.forEach((nx, i) => {
      const active = J.pos >= i - .05;
      x.save(); x.strokeStyle = active ? C.cyan : C.dim; x.fillStyle = C.panel; x.lineWidth = 2; x.shadowColor = C.cyan; x.shadowBlur = active ? 18 : 0;
      x.beginPath(); x.arc(nx, y, 26, 0, 7); x.fill(); x.stroke(); x.restore();
      x.fillStyle = active ? C.txt : C.dim; x.font = '800 12px ui-monospace,Menlo,monospace'; x.fillText(names[i], nx, y + 4);
      x.font = FONT; x.fillStyle = C.dim; x.fillText(roleOf(i, J.hops), nx, y - 40);
      if (J.know[i]) { const k = knowOf(i, J.hops); x.fillStyle = i === J.hops ? C.amber : C.lime; x.fillText(k[0], nx, y + 52); x.fillStyle = C.dim; x.fillText(k[1], nx, y + 68); }
    });
    for (const b of J.burst) { const k = (performance.now() - b.t0) / 700; if (k > 1) continue;
      x.strokeStyle = b.col; x.globalAlpha = 1 - k; x.lineWidth = 3; x.shadowColor = b.col; x.shadowBlur = 16; x.beginPath(); x.arc(xs[b.i], y, 20 + k * 70, 0, 7); x.stroke(); x.globalAlpha = 1; x.shadowBlur = 0; }
    J.burst = J.burst.filter((b) => performance.now() - b.t0 < 700);
    const f = Math.min(J.pos, N - 1), i0 = Math.floor(f), px = i0 >= N - 1 ? xs[N - 1] : xs[i0] + (xs[i0 + 1] - xs[i0]) * (f - i0);
    for (let l = 0; l < J.layers; l++) { const col = colOf(l), r = 12 + (J.layers - l) * 5;
      x.strokeStyle = col; x.lineWidth = 3; x.shadowColor = col; x.shadowBlur = 18; x.beginPath(); x.arc(px, y, r, 0, 7); x.stroke(); }
    x.shadowBlur = 0; x.fillStyle = J.layers === 0 ? C.lime : '#fff'; x.shadowColor = x.fillStyle; x.shadowBlur = 20; x.fillRect(px - 8, y - 8, 16, 16); x.shadowBlur = 0;
    if (J.layers === 0 && J.msg) { x.fillStyle = C.lime; x.font = '700 12px ui-monospace,Menlo,monospace'; x.textAlign = 'right'; x.fillText('“' + J.msg.slice(0, 44) + '”', w - 14, y + 100); x.textAlign = 'center'; }
    x.font = FONT; x.textAlign = 'left';
    for (let k = 0; k < J.hops; k++) { const nm = k === 0 ? 'Guard' : k === J.hops - 1 ? 'Exit' : 'Middle ' + k; const lx = 16 + k * 150; x.fillStyle = colOf(k); x.fillRect(lx, h - 20, 14, 4); x.fillStyle = C.dim; x.fillText(`K${k + 1} ${nm}`, lx + 20, h - 14); }
  }
  (function jloop() { if (document.visibilityState === 'visible') drawJourney(); requestAnimationFrame(jloop); })();
  function hexView(box, hex, ok) {
    const body = $('.hx', box); body.textContent = '';
    const s = hex.slice(0, 168); body.append(s.slice(0, 10)); body.append(el('span', { class: 'hl', text: s.slice(10, 20) })); body.append(s.slice(20) + (hex.length > 168 ? '…' : ''));
    box.classList.toggle('ok', !!ok);
  }
  async function runJourney() {
    if (J.busy) return; J.busy = true; busy($('#j-go'), true);
    try {
      const msg = $('#j-msg').value.trim() || 'hello'; const hv = $('#j-hops').value;
      const d = await api('/api/peel', { message: msg, hops: hv === 'random' ? 'random' : +hv }); const n = d.hops;
      J.path = d.path; J.msg = msg; J.hops = n; J.layers = n; J.pos = 0; J.know = [true]; J.burst = [];
      $('#j-info').textContent = `${d.path.slice(1, n + 1).join(' → ')} · ${n} hops · circuit ${d.circ_id}`;
      const jh = $('#jhex'); jh.textContent = ''; jh.style.gridTemplateColumns = `repeat(${Math.min(n + 1, 4)}, 1fr)`;
      const titles = [`CLIENT WRAPS ${n} LAYERS`, ...d.peel.map((p, i) => `AFTER ${p.role.toUpperCase()}${i && i < n - 1 ? ' ' + i : ''} (−K${i + 1})`)];
      const boxes = titles.map((t, i) => { const b = el('div', { class: 'hexbox' }, el('h4', { text: t, style: 'color:' + (i === n ? C.lime : colOf(i)) }), el('div', { class: 'hx', text: '…' })); jh.append(b); return b; });
      hexView(boxes[0], d.wrap[n].hex, false);
      for (let hop = 1; hop <= n; hop++) {
        await tween(900, (k) => { J.pos = hop - 1 + ease(k); });
        J.pos = hop; J.burst.push({ i: hop, t0: performance.now(), col: colOf(hop - 1) }); J.layers = n - hop; J.know[hop] = true;
        const st = d.peel[hop - 1]; hexView(boxes[hop], st.hex, st.digest_ok); await sleep(400);
      }
      await tween(800, (k) => { J.pos = n + ease(k); }); J.know[n + 1] = true; J.pos = n + 1;
      $('#j-info').textContent += ` · digest ${d.peel[n - 1].digest_ok ? 'MATCH, delivered' : 'no match'} · exit recovered: “${d.recovered.slice(0, 40)}”`;
      markDone('journey'); mascot(`${n} hops, ${n} layers. Nobody saw both ends!`);
    } finally { J.busy = false; busy($('#j-go'), false); }
  }
  MODS.journey = { card: 'm-journey', run: runJourney };

  /* ================================================================ 2 · guard monte carlo */
  function drawGuard(d, upto) {
    const S = [['random', C.red], ['sticky-1', C.lime], ['sticky-3', C.amber]];
    lineChart($('#g-canvas'), d.days, S.map(([k, col]) => ({ ys: d.curves[k].deanonymised, color: col, fill: k === 'random' })), { ymax: 1, fmtY: (v) => pct(v, 0), xunit: 'd', upto });
  }
  async function runGuard() {
    const b = $('#g-go'); busy(b, true);
    try {
      const f = +$('#g-f').value / 100, days = +$('#g-d').value; $('#g-k3').textContent = '…';
      const d = await lab('guard', { f_guard: f, f_exit: f, days, users: 8000 });
      setSrc('src-guard', false, 'MONTE CARLO · ' + d.params.users.toLocaleString() + ' USERS');
      const n = d.days.length;
      await tween(1400, (k) => drawGuard(d, Math.max(2, Math.round(ease(k) * n))));
      drawGuard(d);
      $('#g-k1').textContent = pct(d.headline.random_deanonymised); $('#g-k2').textContent = pct(d.headline.sticky1_deanonymised); $('#g-k3').textContent = d.elapsed_ms + ' ms';
      if (!HERO.guard) { $('#s-guard').textContent = pct(d.headline.random_deanonymised, 0); $('#s-guard2').textContent = pct(d.headline.sticky1_deanonymised, 0); }
      MODS.guard.last = d; markDone('guard'); mascot(`Random guards: ${pct(d.headline.random_deanonymised, 0)} caught! Sticky: only ${pct(d.headline.sticky1_deanonymised, 0)}.`);
    } finally { busy(b, false); }
  }
  async function guardLive() {
    const btn = $('#g-live-go'); busy(btn, true);
    try {
      const net = await lab('arena_net', { network: 'live', budget: 1e9 }), total = net.relays.reduce((t, r) => t + r.bw, 0);
      const atk = await lab('arena_net', { network: 'live', budget: Math.round(total * (+$('#g-f').value / 100) * 2) });
      const out = {};
      for (const gm of ['random', 'sticky']) {
        const st = await lab('arena_live_start', { network: 'live', compromised: atk.greedy, budget: 1e9, guard_mode: gm, users: 16, days: 10, circuits_per_day: 3 });
        for (;;) { await sleep(1200); const j = await lab('measure_job', { job: st.job }); $('#g-live-info').textContent = `${gm}: ${j.msg || ''}`; if (j.status === 'done') { out[gm] = j.result; break; } if (j.status === 'error') throw new Error(j.error); }
      }
      const x = out.random.curve.x; lineChart($('#g-live'), x, [{ ys: out.random.curve.deanonymised, color: C.red, fill: true }, { ys: out.sticky.curve.deanonymised, color: C.lime }, { ys: out.random.curve.guard_exposed, color: C.amber }], { ymax: 1, fmtY: (v) => pct(v, 0), xunit: 'd' });
      $('#g-live-info').textContent = `LIVE (${atk.greedy.join(', ')} compromised, ${pct(out.random.params.p_corr, 0)} correlation success measured): random → ${pct(out.random.deanonymised, 0)} de-anonymised, ${out.random.distinct_guards_per_user} guards/user · sticky → ${pct(out.sticky.deanonymised, 0)}, ${out.sticky.distinct_guards_per_user} guard/user`;
      mascot('Measured with real circuits, not a formula.');
    } finally { busy(btn, false); }
  }
  MODS.guard = { card: 'm-guard', run: runGuard };

  /* ================================================================ 3 · website fingerprinting */
  function drawWF(d) {
    const rows = d.results, base = rows[0].baseline;
    const sig = fit($('#w-sig')); const pages = rows[0].classes, cw = sig.w / pages.length;
    pages.forEach((p, i) => { const s = rows[0].sample[p]; if (!s) return; const mx = Math.max(...s.up, ...s.down, 1); const x0 = i * cw + 8, W2 = cw - 16, mid = sig.h / 2 + 4;
      sig.x.fillStyle = C.dim; sig.x.font = FONT; sig.x.textAlign = 'center'; sig.x.fillText(p, i * cw + cw / 2, 12);
      s.up.forEach((v, j) => { const bw = W2 / s.up.length; sig.x.fillStyle = C.cyan; sig.x.fillRect(x0 + j * bw, mid - (v / mx) * 44, bw - 1, (v / mx) * 44); });
      s.down.forEach((v, j) => { const bw = W2 / s.down.length; sig.x.fillStyle = C.mag; sig.x.fillRect(x0 + j * bw, mid, bw - 1, (v / mx) * 44); }); });
    const { x, w, h } = fit($('#wf-canvas')); const L = 100, R = 190, T = 10, rh = (h - T - 6) / rows.length;
    x.font = FONT; const base_x = L + base * (w - L - R);
    rows.forEach((r, i) => { const y = T + i * rh, bw = r.accuracy * (w - L - R);
      x.fillStyle = C.dim; x.textAlign = 'right'; x.fillText(r.defence, L - 8, y + rh * .62);
      const col = r.accuracy > .85 ? C.red : r.accuracy > .55 ? C.amber : C.lime;
      const g = x.createLinearGradient(L, 0, L + bw, 0); g.addColorStop(0, col + '33'); g.addColorStop(1, col);
      x.fillStyle = g; x.shadowColor = col; x.shadowBlur = 8; x.fillRect(L, y + 3, Math.max(2, bw), rh - 7); x.shadowBlur = 0;
      x.textAlign = 'left'; x.fillStyle = C.txt; x.fillText(pct(r.accuracy, 0), L + bw + 6, y + rh * .62);
      x.fillStyle = C.dim; x.fillText(`+${Math.round(r.bandwidth_overhead * 100)}% bw  +${Math.round(r.latency_overhead * 100)}% lat`, w - R + 50, y + rh * .62); });
    x.strokeStyle = C.amber; x.setLineDash([4, 4]); x.beginPath(); x.moveTo(base_x, T); x.lineTo(base_x, h - 4); x.stroke(); x.setLineDash([]); x.fillStyle = C.amber; x.textAlign = 'left'; x.fillText('guess ' + pct(base, 0), base_x + 4, h - 6);
  }
  async function runWF() {
    const b = $('#w-go'); busy(b, true);
    try {
      const d = await lab('wf', { per_class: +$('#w-n').value }); drawWF(d); MODS.wf.last = d;
      const none = d.results.find((r) => r.defence === 'none'), best = d.results.reduce((a, r) => (r.accuracy < a.accuracy ? r : a));
      if (!HERO.wf) $('#s-wf').textContent = pct(none.accuracy, 0);
      $('#w-note').textContent = `Undefended: ${pct(none.accuracy, 0)} correct page guesses. Padding / delay: ~${pct(d.results.find((r) => r.defence === 'pad-100').accuracy, 0)}. Strongest tunnel (${best.defence}): ${pct(best.accuracy, 0)} but +${Math.round(best.bandwidth_overhead * 100)}% bandwidth, +${Math.round(best.latency_overhead * 100)}% latency.`;
      markDone('wf');
    } finally { busy(b, false); }
  }
  MODS.wf = { card: 'm-wf', run: runWF };

  /* ================================================================ 4 · PoW flood */
  let powData = null;
  function drawPow(d, upto) {
    const o = d.off.series, n = d.on.series, ts = o.t;
    const mx = Math.max(...o.queue, ...n.queue, 1);
    lineChart($('#p-canvas'), ts, [
      { ys: o.queue, color: C.red, fill: true }, { ys: n.queue, color: C.lime, fill: true },
      { ys: n.difficulty, color: C.violet, scale: mx / 24, width: 1.6 }], { ymax: mx * 1.05, fmtY: (v) => Math.round(v), xunit: 's', band: [d.off.params.attack_start, d.off.params.attack_end], upto });
  }
  async function runPow() {
    const b = $('#p-go'); busy(b, true);
    try {
      const d = await lab('pow', { attack_rate: +$('#p-a').value }); powData = d; const n = d.off.series.t.length;
      await tween(5200, (k) => drawPow(d, Math.max(2, Math.round(k * n)))); drawPow(d);
      const so = d.off.summary, sn = d.on.summary;
      $('#p-k1').textContent = pct(so.legit_success_during_attack, 0); $('#p-k2').textContent = pct(sn.legit_success_during_attack, 0);
      $('#p-k3').textContent = `${d.puzzle.solve_ms.toFixed(0)}ms / ${d.puzzle.verify_us.toFixed(0)}µs`;
      if (!HERO.pow) $('#s-pow').textContent = pct(sn.legit_success_during_attack, 0);
      MODS.pow.last = d; markDone('pow'); mascot(`PoW: ${pct(sn.legit_success_during_attack, 0)} of real users survive the flood!`);
    } finally { busy(b, false); }
  }
  async function solvePuzzle() {
    const b = $('#p-solve'); busy(b, true);
    try { const p = await lab('pow_solve', { bits: 18 }); toast(`SHA-256 puzzle ${p.bits} bits: ${p.hashes.toLocaleString()} hashes · solved in ${p.solve_ms.toFixed(1)} ms · server verifies in ${p.verify_us.toFixed(1)} µs · valid=${p.valid}`); }
    finally { busy(b, false); }
  }
  MODS.pow = { card: 'm-pow', run: runPow };

  /* ================================================================ 5 · timing attack */
  const tHist = [];
  function drawTiming() {
    const { x, w, h } = fit($('#t-canvas')); const cx = Math.min(190, w * .32), cy = h - 40, r = Math.min(150, h - 70);
    const last = tHist[tHist.length - 1]; const acc = last ? last.accuracy / 100 : 0;
    x.lineWidth = 16; x.lineCap = 'round'; x.strokeStyle = C.grid; x.beginPath(); x.arc(cx, cy, r, Math.PI, 2 * Math.PI); x.stroke();
    if (last) { const col = acc > .6 ? C.red : acc > .3 ? C.amber : C.lime; x.strokeStyle = col; x.shadowColor = col; x.shadowBlur = 22; x.beginPath(); x.arc(cx, cy, r, Math.PI, Math.PI + acc * Math.PI); x.stroke(); x.shadowBlur = 0;
      x.fillStyle = col; x.font = '900 40px ui-monospace,Menlo,monospace'; x.textAlign = 'center'; x.fillText(last.accuracy.toFixed(0) + '%', cx, cy - 12); }
    x.font = FONT; x.fillStyle = C.dim; x.textAlign = 'center'; x.fillText('users correctly linked to their site', cx, cy + 18);
    const bx = cx + r + 50, bw = w - bx - 12; if (bw < 80) return;
    x.textAlign = 'left'; x.fillText('padding / delay → linked users', bx, 16);
    tHist.slice(-6).forEach((t, i) => { const y = 30 + i * 34, wd = (t.accuracy / 100) * (bw - 150); const col = t.accuracy > 60 ? C.red : t.accuracy > 30 ? C.amber : C.lime;
      x.fillStyle = C.dim; x.fillText(`${t.padding}% / ${t.delay_ms}ms`, bx, y + 14); x.fillStyle = col; x.shadowColor = col; x.shadowBlur = 8; x.fillRect(bx + 92, y + 2, Math.max(2, wd), 16); x.shadowBlur = 0;
      x.fillStyle = C.txt; x.fillText(`${t.accuracy.toFixed(0)}% · +${t.overhead.toFixed(0)}% bw`, bx + 98 + wd, y + 14); });
  }
  async function attack(p, d) { const r = await api('/api/correlate', { padding: p, delay_ms: d, clients: 20, trials: 8 }); tHist.push(r); drawTiming(); return r; }
  async function runTiming() {
    const b = $('#t-go'); busy(b, true);
    try { const r = await attack(+$('#t-p').value, +$('#t-d').value);
      $('#t-note').textContent = `Attacker matched ${r.accuracy.toFixed(0)}% of 20 users (random guess: ${r.baseline}%). Defence cost: +${r.overhead.toFixed(0)}% bandwidth, +${r.latency_ms.toFixed(0)} ms.`; markDone('timing'); }
    finally { busy(b, false); }
  }
  async function sweepTiming() {
    const b = $('#t-sweep'); busy(b, true); busy($('#t-go'), true);
    try { for (const [p, d] of [[0, 0], [25, 50], [50, 100], [100, 300]]) { await attack(p, d); await sleep(150); }
      const a = tHist[tHist.length - 4], z = tHist[tHist.length - 1];
      $('#t-note').textContent = `No defence: ${a.accuracy.toFixed(0)}% linked. Max padding + 300 ms delay: ${z.accuracy.toFixed(0)}% for +${z.overhead.toFixed(0)}% bandwidth. Timing attacks are reduced, never fully removed; the real fix is not letting the attacker watch both ends (sticky guards, trusted relays).`; markDone('timing'); }
    finally { busy(b, false); busy($('#t-go'), false); }
  }
  MODS.timing = { card: 'm-timing', run: async () => { tHist.length = 0; await sweepTiming(); } };

  /* ================================================================ 6 · human mistake */
  async function runHuman() {
    const b = $('#h-go'); busy(b, true);
    try {
      ['#h-s1', '#h-s2'].forEach((s) => $(s).classList.remove('show')); $('#h-http').textContent = ''; $('#h-https').textContent = ''; $('#h-mit').textContent = '';
      const d = await lab('human'); setSrc('src-human', d.source === 'live', d.source === 'live' ? 'LIVE EVIL EXIT' : 'MODEL'); if (d.note) toast(d.note);
      const s = d.http.exit_saw || d.secret;
      const t1 = typeInto($('#h-http'), [['$ alice → login form (plain HTTP)\n', ''], ['  guard → middle → Exit1\n\n', 'k'], ['[EVIL Exit1] INTERCEPTED  POST /login\n', ''], ['  user     = ', 'k'], [s.user + '\n', 'v'], ['  password = ', 'k'], [s.password + '\n', 'v'],
        ['\n' + (d.http.tampered ? 'page was also REWRITTEN (red banner injected)' : 'response untouched'), 'k']], 16);
      const cipher = Array.from({ length: 6 }, () => Array.from({ length: 28 }, () => Math.floor(Math.random() * 16).toString(16)).join('')).join(' ');
      const t2 = typeInto($('#h-https'), [['$ alice → login form (HTTPS)\n', ''], ['  guard → middle → Exit1\n\n', 'k'], ['[EVIL Exit1] TLS record, opaque\n', ''], [cipher, 'cipher'], ['\n\nexit cannot read or modify', 'k']], 16);
      await Promise.all([t1, t2]); $('#h-s1').classList.add('show'); sfx('ガーン!'); mascot('Alice-san, plain HTTP?! The exit read everything!'); await sleep(400); $('#h-s2').classList.add('show');
      const mit = $('#h-mit'); const nodes = d.mitigations.map((m) => { const n = el('div', {}, el('b', { text: m.title }), el('span', { text: ('stops: ' + m.stops + '. ' + m.how).replace(/`/g, '') })); mit.append(n); return n; });
      for (const n of nodes) { await sleep(450); n.classList.add('on'); }
      markDone('human');
    } finally { busy(b, false); }
  }
  MODS.human = { card: 'm-human', run: runHuman };

  /* ================================================================ 7 · bad-exit scanner */
  async function runBadexit() {
    const b = $('#b-go'); busy(b, true); const box = $('#b-exits'); box.textContent = '';
    const ph = ['Exit1', 'Exit2'].map((n) => { const c = el('div', { class: 'exitc scan' }, el('h3', { text: n }), el('div', { class: 'h', text: 'fetching /about via HTTP and HTTPS …' })); box.append(c); return c; });
    try {
      const d = await lab('badexit', { scan: true }); setSrc('src-badexit', d.source === 'live', d.source === 'live' ? 'LIVE SCAN' : d.source.toUpperCase());
      box.textContent = '';
      for (const r of d.exits) { await sleep(500);
        const c = el('div', { class: 'exitc ' + r.verdict }, el('h3', { text: r.nickname + '  ' + (r.endpoint || '') }),
          el('div', { class: 'h', text: `HTTP  sha256 ${r.http_sha || '-'}  (${r.http_bytes ?? '?'} B)` }), el('div', { class: 'h', text: `HTTPS sha256 ${r.https_sha || '-'}  (${r.https_bytes ?? '?'} B)` }),
          el('div', { class: 'verdict ' + (r.verdict === 'TAMPERED' ? 'bad' : 'good'), text: r.verdict === 'TAMPERED' ? '☠ TAMPERED → BLACKLISTED' : '✔ CLEAN' })); box.append(c); }
      $('#s-leak').textContent = d.bad.length + ' / ' + d.exits.length; markDone('badexit'); if (d.bad.length) { sfx('見つけた!'); mascot(`Caught ${d.bad.join(', ')} red-handed!`); }
    } finally { busy(b, false); ph.forEach((p) => p.classList.remove('scan')); }
  }
  MODS.badexit = { card: 'm-badexit', run: runBadexit };

  /* ================================================================ 8 · leak check */
  async function runLeak() {
    const b = $('#l-go'); busy(b, true);
    try {
      const d = await lab('leak'); setSrc('src-leak', d.source === 'live', d.source === 'live' ? 'LIVE' : 'MODEL');
      $('#l-d').textContent = d.direct.peer_ip; $('#l-dn').textContent = ' ← your real address. The server can log, block, or hand it to anyone.';
      $('#l-t').textContent = d.tor.peer_ip; $('#l-tn').textContent = ' ← exit relay' + (d.tor.path ? ' (circuit ' + d.tor.path.join(' → ') + ')' : '') + '. Not you.';
      const ul = $('#l-adv'); ul.textContent = ''; d.advice.forEach((a) => ul.append(el('li', { class: 'ok', text: a.replace(/`/g, '') }))); markDone('leak');
    } finally { busy(b, false); }
  }
  MODS.leak = { card: 'm-leak', run: runLeak };

  /* ================================================================ 9 · opsec */
  const PRESET = {
    http: 'POST http://127.0.2.1:9001/login\nContent-Type: application/x-www-form-urlencoded\n\nuser=alice&password=lab-secret',
    https: 'POST https://127.0.2.1:9443/login\nContent-Type: application/x-www-form-urlencoded\n\nuser=alice&password=lab-secret',
    leak: 'GET https://127.0.2.1:9443/account\nX-Forwarded-For: 203.0.113.77\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\nAccept-Language: ur-PK,ur;q=0.9\n\n',
    cookie: 'GET http://127.0.2.1:9001/account\nCookie: session=ab12cd34ef56\n\n',
  };
  function parseReq(t) {
    const [head, ...rest] = t.replace(/\r/g, '').split('\n\n'); const lines = head.split('\n'); const [method, url] = (lines.shift() || '').trim().split(/\s+/);
    const headers = {}; for (const l of lines) { const i = l.indexOf(':'); if (i > 0) headers[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }
    return { method: method || 'GET', url: url || '', headers, body: rest.join('\n\n') };
  }
  async function runOpsec() {
    const b = $('#o-go'); busy(b, true);
    try {
      const d = await lab('opsec', parseReq($('#o-req').value)); const v = $('#o-v'); v.textContent = d.verdict === 'BLOCK' ? '⛔ BLOCKED before entering the circuit' : d.verdict === 'WARN' ? '⚠ WARNING' : '✔ CLEAN';
      if (d.verdict === 'BLOCK') { sfx('ダメ!'); mascot('Blocked before it left your machine!'); }
      v.className = 'verdict mono ' + (d.verdict === 'BLOCK' ? 'bad' : d.verdict === 'WARN' ? 'warn' : 'good');
      const ul = $('#o-f'); ul.textContent = ''; if (!d.findings.length) ul.append(el('li', { class: 'ok', text: 'No leak: nothing sensitive leaves the client in the clear.' }));
      for (const f of d.findings) ul.append(el('li', { class: f.level }, el('b', { text: f.code + '  ' }), f.message)); markDone('opsec');
    } finally { busy(b, false); }
  }
  MODS.opsec = { card: 'm-opsec', run: async () => { $('#o-req').value = PRESET.http; await runOpsec(); } };

  /* ================================================================ 10 · fingerprint */
  const FP = { mix: 0, dots: [], rep: null };
  function initDots() { let s = 7; const rnd = () => ((s = (s * 16807) % 2147483647) / 2147483647); FP.dots = Array.from({ length: 40 }, (_, i) => ({ rx: rnd(), ry: rnd(), hue: (i * 137.5) % 360 })); }
  function drawFP() {
    const { x, w, h } = fit($('#f-canvas')); const m = ease(FP.mix);
    FP.dots.forEach((d) => { const px = (20 + d.rx * (w - 40)) * (1 - m) + (w / 2) * m + (Math.sin(d.hue) * 6) * m, py = (20 + d.ry * (h - 40)) * (1 - m) + (h / 2) * m + (Math.cos(d.hue) * 6) * m;
      const col = `hsl(${d.hue * (1 - m) + 185 * m},95%,${60}%)`; x.fillStyle = col; x.shadowColor = col; x.shadowBlur = 12 + 10 * m; x.beginPath(); x.arc(px, py, 5 + 2 * m, 0, 7); x.fill(); });
    x.shadowBlur = 0; x.font = '800 14px ui-monospace,Menlo,monospace'; x.textAlign = 'center'; x.fillStyle = m > .5 ? C.lime : C.red;
    x.fillText(m > .5 ? '40 users = 1 fingerprint' : '40 users = 40 unique fingerprints', w / 2, h - 12);
  }
  async function showFP(uniform) {
    if (!FP.rep) FP.rep = await lab('fingerprint');
    const r = uniform ? FP.rep.uniform : FP.rep.raw; $('#f-k1').textContent = r.unique_fingerprints; $('#f-k2').textContent = r.entropy_bits.toFixed(2); $('#f-k3').textContent = r.median_anonymity_set;
    const from = FP.mix, to = uniform ? 1 : 0; await tween(1300, (k) => { FP.mix = from + (to - from) * k; drawFP(); });
  }
  MODS.fpr = { card: 'm-fpr', run: async () => { await showFP(false); await sleep(700); await showFP(true); markDone('leak'); } };

  /* ================================================================ 13 · packet walk + wireshark (LIVE) */
  const W = { paths: [], files: {}, sel: null, data: null, idx: -1, cap: 'ALL', pick: -1, tab: 1, busy: false, anim: null, fileB64: '', fileName: '',
    topo: null, mesh: { hops: 4, pick: [], spin: null }, hits: [], autoBusy: false, live: false };
  const hexToBytes = (h) => { const b = new Uint8Array(h.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16); return b; };
  const asciiOf = (b) => Array.from(b, (v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : '.')).join('');
  const hx = (n, w = 8) => '0x' + (n >>> 0).toString(16).padStart(w, '0');
  const STATIC_TOPO = { live: false, relays: Array.from({ length: 8 }, (_, i) => ({ name: 'R' + (i + 1), ip: '127.0.1.' + (i + 1), guard: true, up: true, bandwidth_kbps: 1000, country: '' })),
    exits: [{ name: 'Exit1', ip: '127.0.1.9', up: true, bandwidth_kbps: 1000, country: '' }, { name: 'Exit2', ip: '127.0.1.10', up: true, bandwidth_kbps: 1000, country: '' }], churn: [] };
  const topo = () => W.topo || STATIC_TOPO;
  const guardsOf = () => topo().relays.filter((r) => r.guard !== false);
  const colPool = (c, hops) => (c === hops - 1 ? topo().exits : c === 0 ? guardsOf() : topo().relays);
  const relInfo = (nm) => topo().relays.concat(topo().exits).find((r) => r.name === nm);
  function normalise(d) { // offline crypto demo -> same shape as the live capture
    if (d.live) return d;
    d.steps.forEach((s, i) => { s.outer = s.tcp ? 'TCP' : 'RELAY'; s.circ_on_link = d.circ_id; s.t_ms = +(i * 0.037 * 1000).toFixed(1); s.pcap_no = null;
      const nx = d.steps[i + 1]; if (!s.after && nx && nx.cell === s.cell && !nx.tcp) s.after = nx.wire; if (s.tcp && s.tcp_cmd === 'DATA') s.tcp_cmd = 'DATA'; });
    return d;
  }
  async function loadTopo() {
    try { const t = await lab('walk_topology', {}); if (t.live && t.relays.length) { W.topo = t; W.live = true; } else { W.topo = null; W.live = false; } } catch (e) { W.topo = null; W.live = false; }
    const t = topo(), up = t.relays.filter((r) => r.up).length + t.exits.filter((r) => r.up).length, down = t.relays.length + t.exits.length - up;
    $('#w-topo').textContent = W.live ? `LIVE consensus: ${t.relays.length} relays + ${t.exits.length} exits · ${down ? down + ' offline (churn) · ' : ''}geo ${t.geo}` : 'network not running: offline crypto demo (start the lab for live capture)';
    $('#src-walk').textContent = W.live ? 'LIVE CAPTURE ON lo · REAL CELLS' : 'OFFLINE · REAL CRYPTO ONLY'; $('#src-walk').className = 'src ' + (W.live ? 'live' : 'model');
  }
  function stepProto(s) { return s.tcp ? (s.tcp_cmd === 'DATA' && /^(GET|POST|HTTP)/.test(asciiOf(hexToBytes(s.wire.slice(0, 10)))) ? 'HTTP' : 'TCP') : 'OnionSim'; }
  function stepInfoText(i, inside, capName) {
    const s = W.data.steps[i], cid = hx(s.circ_on_link), atDst = inside && capName === s.dst.name, atSrc = inside && capName === s.src.name;
    if (s.tcp) {
      if (s.tcp_cmd !== 'DATA') return `TCP ${s.tcp_cmd} ${s.src.port} → ${s.dst.port}${s.tcp_cmd === 'SYN' ? ' (exit opens a connection to the website)' : ''}`;
      const first = asciiOf(hexToBytes(s.wire)).split('..')[0];
      return `${first.slice(0, 60)} (${s.wire.length / 2} B PLAINTEXT)`;
    }
    if (s.outer === 'CREATE') return `CREATE circ=${cid} (ntor: client key X → ${s.dst.name})`;
    if (s.outer === 'CREATED') return `CREATED circ=${cid} (ntor: relay key Y + AUTH)`;
    if (s.outer === 'DESTROY') return `DESTROY circ=${cid} (circuit torn down)`;
    if (atDst && s.rp) return `circ=${cid} → ${s.dst.name} decrypts: ${s.rp.cmd_name}${s.rp.length ? ' ' + s.rp.length + 'B' : ''}`;
    if (atSrc && s.origin_plain) return `circ=${cid} ← ${s.src.name} created: ${s.origin_plain.cmd_name}${s.origin_plain.length ? ' ' + s.origin_plain.length + 'B' : ''}`;
    if (atDst) return `circ=${cid} → ${s.dst.name}: ${s.dir === 'fwd' ? 'peels its layer, digest no match, forwards' : 'adds its layer, forwards'}`;
    return `RELAY circ=${cid}, 507 B encrypted (${s.layers_left} layer${s.layers_left > 1 ? 's' : ''})`;
  }
  function visibleSteps() {
    const f = ($('#w-filter').value || '').toLowerCase(), inside = $('#w-in').checked, out = [];
    for (let i = 0; i <= W.idx; i++) {
      const s = W.data.steps[i]; if (W.cap !== 'ALL' && s.src.name !== W.cap && s.dst.name !== W.cap) continue;
      const row = { i, proto: stepProto(s), info: stepInfoText(i, inside, W.cap) };
      if (f && !`${row.proto} ${row.info} ${s.src.ip} ${s.dst.ip} ${s.src.name} ${s.dst.name} ${s.outer}`.toLowerCase().includes(f)) continue;
      out.push(row);
    } return out;
  }
  function renderRows() {
    const tb = $('#w-rows'); tb.textContent = ''; if (!W.data) return; const rows = visibleSteps();
    rows.forEach((r) => { const s = W.data.steps[r.i]; const tr = el('tr', { class: s.dir + (r.i === W.idx ? ' cur' : '') + (r.i === W.pick ? ' pick' : '') },
      el('td', { text: s.pcap_no || r.i + 1 }), el('td', { text: (s.t_ms / 1000).toFixed(6) }), el('td', { text: `${s.src.ip}:${s.src.port}` }), el('td', { text: `${s.dst.ip}:${s.dst.port}` }),
      el('td', { text: r.proto }), el('td', { text: s.tcp ? s.wire.length / 2 : 512 }), el('td', { text: r.info }));
      tr.addEventListener('click', () => { W.pick = r.i; renderRows(); renderDetail(); }); tb.append(tr); });
    $('#w-cnt').textContent = `${rows.length} packets displayed`; const box = $('#w-rows').closest('.ws-list'); if (rows.length) box.scrollTop = box.scrollHeight;
  }
  function renderHex(buf, ranges, sel) {
    const pre = $('#w-hex'); pre.textContent = ''; if (!buf) { pre.textContent = '(nothing to show)'; return; }
    const b = hexToBytes(buf), cls = new Array(b.length).fill('');
    (ranges || []).forEach(([a, z, c]) => { for (let k = a; k < Math.min(z, b.length); k++) cls[k] = c; });
    const on = (p) => (sel && p >= sel[0] && p < sel[1] ? ' sel' : '');
    for (let o = 0; o < b.length; o += 16) {
      const line = el('span'); line.append(o.toString(16).padStart(4, '0') + '  ');
      for (let k = 0; k < 16; k++) { const p = o + k; if (p >= b.length) { line.append('   '); continue; } line.append(el('span', { class: cls[p] + on(p), text: b[p].toString(16).padStart(2, '0') + ' ' })); if (k === 7) line.append(' '); }
      line.append(' '); for (let k = 0; k < 16 && o + k < b.length; k++) { const p = o + k; line.append(el('span', { class: cls[p] + on(p), text: asciiOf([b[p]]) })); }
      pre.append(line, '\n');
    }
  }
  let HEXCTX = null;
  function showHex(sel) { const c = HEXCTX; if (!c) { renderHex(null); return; } const two = W.tab === 2 && c.after; $('#w-t1').classList.toggle('ghost', two); $('#w-t2').classList.toggle('ghost', !two); renderHex(two ? c.after : c.wire, two ? c.afterRanges : c.wireRanges, sel || null); }
  function fld(box, text, tab, a, z) { const d = el('div', { class: 'fld', text }); if (a != null) d.addEventListener('click', () => { W.tab = tab; showHex([a, z]); }); box.append(d); return d; }
  function renderDetail() {
    const tree = $('#w-tree'), know = $('#w-know'); tree.textContent = ''; know.textContent = ''; HEXCTX = null;
    if (!W.data || W.pick < 0 || W.pick > W.idx) { tree.append(el('p', { class: 'dim mono', text: 'Select a packet above.', style: 'font-size:12px' })); renderHex(null); return; }
    const d = W.data, i = W.pick, s = d.steps[i], n = d.hops, inside = $('#w-in').checked, cap = W.cap === 'ALL' ? s.dst.name : W.cap;
    const atDst = inside && cap === s.dst.name, atSrc = inside && cap === s.src.name;
    const sec = (title, open) => { const e = el('details', open ? { open: '' } : {}, el('summary', { text: title })); tree.append(e); return e; };
    const fr = sec(`Frame ${s.pcap_no || i + 1}: ${s.tcp ? s.wire.length / 2 : 512} bytes of payload, captured ${d.live ? 'live on lo' : '(offline demo)'} at +${s.t_ms.toFixed(3)} ms`);
    fld(fr, `Link: ${s.src.name} → ${s.dst.name} (${s.dir === 'fwd' ? 'toward the website' : 'toward the client'})`); fld(fr, `Logical cell #${s.cell + 1}: ${d.cells[s.cell].cmd} ${d.cells[s.cell].label}`);
    const ip = sec('Internet Protocol Version 4', true); fld(ip, `Source Address: ${s.src.ip}  (${s.src.name}${relInfo(s.src.name) && relInfo(s.src.name).country ? ', ' + relInfo(s.src.name).country : ''})`); fld(ip, `Destination Address: ${s.dst.ip}  (${s.dst.name})`);
    const tc = sec('Transmission Control Protocol'); fld(tc, `Source Port: ${s.src.port}`); fld(tc, `Destination Port: ${s.dst.port}`); if (s.tcp) fld(tc, `Flags: ${s.tcp_cmd}`);
    const wr = [], ar = []; let after = null;
    if (s.tcp) {
      const ap = sec(s.tcp_cmd === 'DATA' ? 'Hypertext Transfer Protocol: PLAINTEXT (the exit-to-website hop is not onion-encrypted)' : `TCP ${s.tcp_cmd}`, true);
      if (s.wire.length) { asciiOf(hexToBytes(s.wire)).split('..').slice(0, 10).forEach((ln) => { if (ln.trim()) fld(ap, ln.slice(0, 110)); }); wr.push([0, s.wire.length / 2, 'b4']); }
    } else {
      wr.push([0, 4, 'b1'], [4, 5, 'b2'], [5, 512, 'b3']);
      const oc = sec(`OnionSim Cell: ${s.outer}`, true); fld(oc, `Circuit ID: ${hx(s.circ_on_link)}  (bytes 0-3, this link only: every relay picks a new ID)`, 1, 0, 4); fld(oc, `Command: ${s.outer} (byte 4)`, 1, 4, 5);
      if (s.outer === 'CREATE') { fld(oc, 'ntor client ephemeral X (X25519): ' + s.wire.slice(10, 74), 1, 5, 37); fld(oc, 'Target node ID: ' + s.wire.slice(74, 114), 1, 37, 57); wr.push([5, 37, 'b4'], [37, 57, 'b5']); }
      else if (s.outer === 'CREATED') { fld(oc, 'ntor relay ephemeral Y (X25519): ' + s.wire.slice(10, 74), 1, 5, 37); fld(oc, 'AUTH (HMAC-SHA256): ' + s.wire.slice(74, 138), 1, 37, 69); wr.push([5, 37, 'b4'], [37, 69, 'b5']); }
      else if (s.outer === 'DESTROY') fld(oc, `Reason: ${parseInt(s.wire.slice(10, 12), 16)}`, 1, 5, 6);
      else fld(oc, `Payload: 507 bytes, encrypted under ${s.layers_left} onion layer${s.layers_left > 1 ? 's' : ''}`, 1, 5, 512);
      const rel = (p, title) => { const t = sec(title, true); ar.push([0, 4, 'b1'], [4, 5, 'b2'], [5, 6, 'b3'], [6, 8, 'b4'], [8, 12, 'b5'], [12, 14, 'b2'], [14, 14 + p.length, 'b4']);
        fld(t, `Relay command: ${p.cmd_name} (${p.cmd})`, 2, 5, 6); fld(t, `Stream ID: ${p.stream}`, 2, 6, 8); fld(t, `Digest: ${p.digest} (truncated HMAC-SHA256 matched this hop's key)`, 2, 8, 12); fld(t, `Length: ${p.length}`, 2, 12, 14);
        if (p.length) fld(t, `Data: ${p.data_ascii.slice(0, 90)}${p.length > 90 ? '…' : ''}`, 2, 14, 14 + p.length);
        if (p.cmd_name === 'BEGIN') fld(t, `→ the destination is learned HERE and only here: ${p.data_ascii.replace(/\.$/, '')}`);
        if (p.cmd_name === 'EXTEND') fld(t, '→ "please extend the circuit to the next relay" (its IP, port, node ID, client key X)');
        fld(t, `Padding: ${498 - p.length} random bytes`, 2, 14 + p.length, 512); };
      if (s.outer === 'RELAY' && atDst && s.rp) { after = s.dec || s.wire; if (s.dst.name === 'CLIENT') { rel(s.rp, `Client removes all layers: this cell came from ${s.client_origin}`); after = null; } else rel(s.rp, `Inside ${s.dst.name}: peels layer K${s.link + 1}, digest MATCH → this cell is for ${s.dst.name}`); }
      else if (s.outer === 'RELAY' && atSrc && s.origin_plain) rel(s.origin_plain, `Inside ${s.src.name}: it CREATED this cell, then encrypted it with its backward key`);
      else if (s.outer === 'RELAY' && atDst && s.after) { after = s.after; const t = sec(`Inside ${s.dst.name}: ${s.dir === 'fwd' ? 'peels layer K' + (s.link + 1) + ', digest does not match → not for me, forward' : 'adds its backward layer and forwards'}`, true); ar.push([0, 4, 'b1'], [4, 5, 'b2'], [5, 512, 'b3']); fld(t, `New circuit ID on the next link: ${hx(parseInt(s.after.slice(0, 8), 16))}`, 2, 0, 4); fld(t, 'Payload is still unreadable to this relay', 2, 5, 512); }
      else if (inside && s.outer === 'RELAY') sec(`${cap} cannot open this cell from here: pick the receiving node (${s.dst.name})`);
    }
    HEXCTX = { wire: s.wire, after, wireRanges: wr, afterRanges: ar }; W.tab = after ? 2 : 1; $('#w-t2').hidden = !after; showHex();
    const L = [], ipOf = (nm) => (d.nodes.find((x) => x.name === nm) || {}).ip, pathIdx = d.path.indexOf(s.dst.name), prev = d.path[pathIdx - 1], nx = d.path[pathIdx + 1];
    if (s.tcp) L.push(`<b>Anyone on this link sees</b> ${s.src.ip} ↔ ${s.dst.ip} <b>and the plaintext</b>. The website sees the exit (${d.nodes[n].ip}), never you (${d.nodes[0].ip}).`);
    else if (!inside) L.push(`<b>A sniffer on this link sees:</b> ${s.src.ip} → ${s.dst.ip}, 512 bytes, the time, and circuit ID ${hx(s.circ_on_link)} (valid on this link only).`, '<span class="no">It cannot read</span> the website, the data, or which relay command this is. Tick "I am inside this node" to use the node\'s key.');
    else if (s.dst.name === 'CLIENT') L.push('<b>The client</b> holds every hop key: it reads everything.');
    else if (s.dst.name !== 'WEB') { const k = d.path.indexOf(s.dst.name), role = k === 1 ? 'GUARD' : k === n ? 'EXIT' : 'MIDDLE';
      L.push(`<b>${s.dst.name} (${role})</b> knows only its neighbours: ${prev === 'CLIENT' ? '<b>YOUR IP</b> ' : prev + ' '}${ipOf(prev)} and ${nx === 'WEB' ? 'the website ' : nx + ' '}${ipOf(nx)}.`);
      L.push(role === 'EXIT' ? '<b>It reads the destination and the plaintext</b> but <span class="no">does not know who you are</span>.' : role === 'GUARD' ? '<span class="no">It cannot see</span> the destination or the data.' : '<span class="no">It knows neither end.</span>'); }
    know.innerHTML = L.map((x) => '<div>' + x + '</div>').join('');
  }
  function meshState() { if (W.data) return { hops: W.data.hops, pick: W.data.path.slice(1, W.data.hops + 1), spin: null }; return W.mesh; }
  function drawWalk() {
    const c = $('#w-canvas'); if (!c) return; const { x, w, h } = fit(c); const m = meshState(), hops = m.hops, N = hops + 2; W.hits = [];
    const xs = Array.from({ length: N }, (_, i) => 56 + (i * (w - 112)) / (N - 1)), top = 40, span = h - top - 34;
    const pool = (col) => (col === 0 ? [{ name: 'CLIENT' }] : col === N - 1 ? [{ name: 'WEB' }] : colPool(col - 1, hops));
    const posOf = (col, name) => { const p = pool(col); if (p.length === 1) return [xs[col], top + span / 2]; const k = Math.max(0, p.findIndex((r) => r.name === name)); return [xs[col], top + 6 + (span - 12) * (k / (p.length - 1))]; };
    const chosen = (col) => (col === 0 ? 'CLIENT' : col === N - 1 ? 'WEB' : m.pick[col - 1] || null);
    const titles = (col) => (col === 0 ? 'CLIENT 127.0.3.40' : col === N - 1 ? 'WEBSITE' : col === 1 ? 'GUARD' : col === N - 2 ? 'EXIT' : 'MIDDLE ' + (col - 1));
    x.font = FONT; x.textAlign = 'center'; for (let col = 0; col < N; col++) { x.fillStyle = C.dim; x.fillText(titles(col), xs[col], 16); }
    x.lineWidth = 1; x.strokeStyle = C.grid; x.globalAlpha = .22;
    for (let col = 0; col < N - 1; col++) for (const a of pool(col)) for (const b of pool(col + 1)) { const p = posOf(col, a.name), q = posOf(col + 1, b.name); x.beginPath(); x.moveTo(p[0], p[1]); x.lineTo(q[0], q[1]); x.stroke(); }
    x.globalAlpha = 1;
    const full = Array.from({ length: N }, (_, col) => chosen(col));
    for (let col = 0; col < N - 1; col++) if (full[col] && full[col + 1]) glowLine(x, [posOf(col, full[col]), posOf(col + 1, full[col + 1])], C.cyan, 3, 12);
    for (let col = 0; col < N; col++) {
      const p = pool(col), dense = p.length > 12;
      for (const r of p) { const [px, py] = posOf(col, r.name), on = chosen(col) === r.name, spin = m.spin && m.spin.col === col - 1 && m.spin.name === r.name, isCap = W.data && W.cap === r.name && on, down = r.up === false;
        const rr = col === 0 || col === N - 1 ? 22 : on || spin ? 15 : dense ? 5 : 12; W.hits.push({ x: px, y: py, r: Math.max(rr, 7) + 3, col, name: r.name, on, r0: r });
        x.save(); x.fillStyle = spin ? C.amber : down ? C.grid : C.panel; x.strokeStyle = isCap ? C.mag : spin ? C.amber : on ? C.cyan : down ? C.red : C.grid; x.lineWidth = on || spin ? 3 : 1.3;
        x.shadowColor = isCap ? C.mag : C.cyan; x.shadowBlur = on || spin ? 16 : 0; x.globalAlpha = on || spin || col === 0 || col === N - 1 ? 1 : down ? .35 : .7; x.beginPath(); x.arc(px, py, rr, 0, 7); x.fill(); x.stroke(); x.restore();
        if (!dense || on || spin || col === 0 || col === N - 1) { x.fillStyle = spin ? '#000' : on ? C.txt : C.dim; x.font = `800 ${rr > 14 ? 10 : 9}px ui-monospace,Menlo,monospace`; x.fillText(r.name === 'CLIENT' ? 'YOU' : r.name, px, py + 3); }
        if (on && r.country) { x.font = '9px ui-monospace,Menlo,monospace'; x.fillStyle = C.dim; x.fillText(`${r.country} · ${(r.bandwidth_kbps / 1000).toFixed(1)} MB/s`, px, py + rr + 12); } }
    }
    if (W.hover && !W.data) { const hv = W.hover; const t = `${hv.name}${hv.r0.country ? ' · ' + hv.r0.country : ''}${hv.r0.bandwidth_kbps ? ' · ' + (hv.r0.bandwidth_kbps / 1000).toFixed(1) + ' MB/s' : ''}${hv.r0.up === false ? ' · OFFLINE' : ''}`; x.font = FONT; const tw = x.measureText(t).width + 12;
      x.fillStyle = C.panel; x.strokeStyle = C.cyan; x.fillRect(hv.x - tw / 2, hv.y - 30, tw, 18); x.strokeRect(hv.x - tw / 2, hv.y - 30, tw, 18); x.fillStyle = C.txt; x.textAlign = 'center'; x.fillText(t, hv.x, hv.y - 17); }
    x.textAlign = 'left'; x.font = '700 12px ui-monospace,Menlo,monospace';
    if (!W.data) { x.fillStyle = C.dim; x.fillText(m.pick.filter(Boolean).length ? 'path: ' + ['YOU', ...m.pick.filter(Boolean), 'WEB'].join(' → ') : 'Auto-select (Tor-like: bandwidth-weighted), pick a candidate path, or click one relay per column', 12, h - 10); return; }
    const d = W.data, cur = W.idx >= 0 ? d.steps[W.idx] : null; let px = posOf(0, 'CLIENT')[0], py = posOf(0, 'CLIENT')[1], layers = d.hops, label = 'ready';
    if (cur) { const si = d.path.indexOf(cur.src.name), di = d.path.indexOf(cur.dst.name), k = W.anim ? Math.min(1, (performance.now() - W.anim) / 650) : 1, p = posOf(si, cur.src.name), q = posOf(di, cur.dst.name);
      px = p[0] + (q[0] - p[0]) * ease(k); py = p[1] + (q[1] - p[1]) * ease(k); layers = cur.layers_left || 0;
      label = `${cur.outer === 'RELAY' ? (cur.dir === 'fwd' ? 'request' : 'reply') : cur.outer} · ${cur.tcp ? 'PLAINTEXT' : cur.outer === 'RELAY' ? layers + ' layer' + (layers > 1 ? 's' : '') : 'handshake, no layers'} · +${cur.t_ms.toFixed(1)} ms`; }
    for (let l = 0; l < layers; l++) { const cc = colOf(l); x.strokeStyle = cc; x.lineWidth = 3; x.shadowColor = cc; x.shadowBlur = 14; x.beginPath(); x.arc(px, py, 9 + (layers - l) * 4, 0, 7); x.stroke(); }
    x.shadowBlur = 0; x.fillStyle = cur && cur.tcp ? C.amber : cur && cur.outer !== 'RELAY' ? C.violet || C.mag : '#fff'; x.fillRect(px - 6, py - 6, 12, 12);
    x.fillStyle = cur && cur.dir === 'bwd' ? C.lime : C.cyan; x.fillText(label, 12, 36);
  }
  (function wloop() { if (document.visibilityState === 'visible') drawWalk(); requestAnimationFrame(wloop); })();
  function wState() {
    const d = W.data; if (!d) return; const s = W.idx >= 0 ? d.steps[W.idx] : null, done = W.idx >= d.steps.length - 1;
    $('#w-state').textContent = s ? `frame ${W.idx + 1}/${d.steps.length} · +${s.t_ms.toFixed(1)} ms · cell #${s.cell + 1} (${d.cells[s.cell].cmd}) · ${s.src.name} → ${s.dst.name}` : `ready · ${d.steps.length} real frames of this circuit${d.live ? ` (out of ${d.frames_captured} captured on lo)` : ''}`;
    $('#w-next').disabled = done; $('#w-cell').disabled = done; $('#w-all').disabled = done; if (done) showResult();
  }
  function showResult() {
    const d = W.data, r = d.result, box = $('#w-result'); box.textContent = '';
    const who = r.server_saw_ip ? ` · the website saw ${r.server_saw_ip}, not you (${d.nodes[0].ip})` : '';
    const tm = r.total_ms != null ? ` · circuit build ${r.build_ms} ms, request ${r.total_ms} ms` : '';
    if (r.kind === 'text') box.append(el('span', { text: `Delivered: “${r.sent.slice(0, 60)}”${who}${tm}` }));
    if (r.kind === 'upload') box.append(el('span', { text: `Uploaded ${r.name} (${r.size} B): server SHA-256 ${r.match ? 'MATCHES' : 'DIFFERS'} (${(r.sha256 || '').slice(0, 16)}…)${who}${tm}` }));
    if (r.kind === 'download') { const bytes = Uint8Array.from(atob(r.file_b64), (ch) => ch.charCodeAt(0)); const url = URL.createObjectURL(new Blob([bytes]));
      box.append(el('span', { text: `Downloaded ${r.name} (${r.size} B), SHA-256 ${r.match ? 'MATCHES' : 'DIFFERS'}${tm}  ` }), el('a', { href: url, download: r.name, text: '⬇ save file' })); }
    markDone('walk'); mascot('Every frame you stepped through was really on the wire.'); sfx('完了!');
  }
  async function wStep(n = 1) {
    if (!W.data || W.busy) return; W.busy = true;
    try { for (let k = 0; k < n && W.idx < W.data.steps.length - 1; k++) { W.idx++; W.anim = performance.now(); W.pick = W.idx; renderRows(); renderDetail(); wState(); if (n > 1) await sleep(260); } }
    finally { W.busy = false; }
  }
  async function wCell() { const s = W.data.steps, cur = s[Math.min(W.idx + 1, s.length - 1)].cell; while (W.idx + 1 < s.length) { await wStep(1); await sleep(300); if (s[W.idx].cell === cur && (s[W.idx].dst.name === 'WEB' || s[W.idx].dst.name === 'CLIENT' || s[W.idx].rp)) break; } }
  function pathCard(p) {
    const d = el('div', { class: 'wkp' + (W.sel && W.sel.id === p.id ? ' sel' : '') }, el('b', { text: `#${p.id} · ${p.hops} hops` }), el('div', { text: ['YOU', ...p.path, 'WEB'].join(' → ') }),
      el('div', { class: 'dim', text: p.note || '' }));
    d.addEventListener('click', () => { W.sel = p; W.mesh = { hops: p.hops, pick: p.path.slice(), spin: null }; W.data = null; $('#w-ctl').hidden = true; renderPaths(); }); return d;
  }
  function renderPaths() { const b = $('#w-paths'); b.textContent = ''; W.paths.forEach((p) => b.append(pathCard(p))); }
  function torPick(poolRows, exclude) { const c = poolRows.filter((r) => r.up !== false && !exclude.includes(r.name)); let tot = c.reduce((t, r) => t + (r.bandwidth_kbps || 1), 0), u = Math.random() * tot;
    for (const r of c) { u -= r.bandwidth_kbps || 1; if (u <= 0) return r.name; } return c.length ? c[c.length - 1].name : null; }
  function wFind() {
    W.paths = []; for (let i = 0; i < 5; i++) { const hops = 3 + (i % 4), pick = []; for (let c = 0; c < hops; c++) pick.push(torPick(colPool(c, hops), pick));
      if (pick.every(Boolean)) { const ms = pick.map((nm) => relInfo(nm)); W.paths.push({ id: i + 1, hops, path: pick, note: ms.map((r) => r.country).filter(Boolean).join(' → ') + (ms.some((r) => r.bandwidth_kbps) ? ` · bottleneck ${(Math.min(...ms.map((r) => r.bandwidth_kbps)) / 1000).toFixed(1)} MB/s` : '') }); } }
    renderPaths(); $('#w-pinfo').textContent = 'bandwidth-weighted like Tor; click a card to choose it';
  }
  async function wAuto() {
    const sel = $('#w-hops').value, hops = sel === 'random' ? 3 + Math.floor(Math.random() * 4) : +sel, pick = Array(hops).fill(null);
    W.data = null; W.idx = -1; $('#w-ctl').hidden = true; $('#w-result').textContent = ''; W.sel = null; renderPaths(); W.cap = 'ALL'; W.mesh = { hops, pick, spin: null }; busy($('#w-auto'), true); W.autoBusy = true;
    try { for (let c = 0; c < hops; c++) { const p = colPool(c, hops).filter((r) => r.up !== false && !pick.includes(r.name)); let t = 60;
        for (let k = 0; k < 12; k++) { W.mesh = { hops, pick, spin: { col: c, name: p[Math.floor(Math.random() * p.length)].name } }; await sleep(t); t += 12; }
        pick[c] = torPick(colPool(c, hops), pick); W.mesh = { hops, pick, spin: null }; await sleep(180); }
      W.sel = { id: 'auto', hops, path: pick.slice() }; mascot(`Path chosen: ${pick.join(' → ')}`); sfx('決定!');
    } finally { busy($('#w-auto'), false); W.autoBusy = false; }
  }
  function setMode() { const m = $('#w-mode').value; $('#w-text').hidden = m !== 'text'; $('#w-pick').hidden = m !== 'upload'; $('#w-fname').hidden = m !== 'upload'; $('#w-dl').hidden = m !== 'download'; }
  async function wPrep() {
    if (W.autoBusy) { toast('wait: the dice are still choosing relays'); return; }
    if (!W.sel && W.mesh.pick.length && W.mesh.pick.every(Boolean)) W.sel = { id: 'custom', hops: W.mesh.hops, path: W.mesh.pick.slice() };
    if (!W.sel) { toast('select a path first: Auto-select, a candidate card, or one relay per column'); return; }
    const btn = $('#w-prep'); busy(btn, true); $('#w-state').textContent = W.live ? 'building a real circuit and capturing on lo…' : 'offline crypto demo…';
    try { const m = $('#w-mode').value, body = { path: W.sel.path, mode: m };
      if (m === 'text') body.text = $('#w-text').value || 'hello'; if (m === 'upload') { if (!W.fileB64) { toast('choose a file first'); return; } body.data_b64 = W.fileB64; body.filename = W.fileName; } if (m === 'download') body.filename = $('#w-dl').value;
      if (W.live) W.data = await lab('walk_live', body); else { if (W.sel.path.some((p) => !/^(R[1-8]|Exit[12])$/.test(p))) { toast('offline demo supports R1-R8 / Exit1-2 only'); return; } W.data = normalise(await lab('walk_start', body)); }
      W.idx = -1; W.pick = -1; W.cap = 'ALL'; W.anim = null; $('#w-result').textContent = ''; $('#w-ctl').hidden = false; $('#w-pcap').hidden = !W.data.pcap_b64;
      const cap = $('#w-cap'); cap.textContent = ''; cap.append(el('option', { value: 'ALL', text: 'all links (whole circuit)' })); W.data.path.forEach((nm, i) => cap.append(el('option', { value: nm, text: `${nm}  (${W.data.nodes[i].ip})` })));
      renderRows(); renderDetail(); wState(); mascot(W.live ? `Real ${W.data.hops}-hop circuit captured: ${W.data.steps.length} frames. Step through them!` : 'Offline demo ready.');
    } finally { busy(btn, false); }
  }
  function downloadPcap() { if (!W.data || !W.data.pcap_b64) return; const bytes = Uint8Array.from(atob(W.data.pcap_b64), (ch) => ch.charCodeAt(0));
    const a = el('a', { href: URL.createObjectURL(new Blob([bytes], { type: 'application/vnd.tcpdump.pcap' })), download: `onionsim-walk-${W.data.walk_id}.pcap` }); document.body.append(a); a.click(); a.remove(); }
  function wireWalk() {
    const safe = (fn) => () => Promise.resolve(fn()).catch((e) => toast(e.message));
    $('#w-find').addEventListener('click', safe(wFind)); $('#w-auto').addEventListener('click', safe(wAuto)); $('#w-prep').addEventListener('click', safe(wPrep)); $('#w-refresh').addEventListener('click', safe(loadTopo));
    $('#w-next').addEventListener('click', () => wStep(1)); $('#w-cell').addEventListener('click', () => wCell()); $('#w-all').addEventListener('click', () => wStep(9999)); $('#w-pcap').addEventListener('click', downloadPcap);
    $('#w-reset').addEventListener('click', () => { if (!W.data) return; W.idx = -1; W.pick = -1; W.anim = null; $('#w-result').textContent = ''; renderRows(); renderDetail(); wState(); });
    $('#w-mode').addEventListener('change', setMode); $('#w-pick').addEventListener('click', () => $('#w-file').click());
    $('#w-file').addEventListener('change', async (e) => { const f = e.target.files[0]; if (!f) return; if (f.size > 65536) { toast('upload limit is 64 KB'); return; } const buf = new Uint8Array(await f.arrayBuffer()); let s = ''; buf.forEach((v) => { s += String.fromCharCode(v); });
      W.fileB64 = btoa(s); W.fileName = f.name; $('#w-fname').textContent = `${f.name} (${f.size} B)`; });
    $('#w-cap').addEventListener('change', () => { W.cap = $('#w-cap').value; renderRows(); renderDetail(); });
    $('#w-in').addEventListener('change', () => { renderRows(); renderDetail(); }); $('#w-filter').addEventListener('input', renderRows);
    $('#w-t1').addEventListener('click', () => { W.tab = 1; showHex(); }); $('#w-t2').addEventListener('click', () => { W.tab = 2; showHex(); });
    const cv = $('#w-canvas'), hit = (e) => { const b = cv.getBoundingClientRect(), mx = e.clientX - b.left, my = e.clientY - b.top; return W.hits.find((p) => Math.hypot(p.x - mx, p.y - my) <= p.r); };
    cv.addEventListener('mousemove', (e) => { W.hover = hit(e) || null; }); cv.addEventListener('mouseleave', () => { W.hover = null; });
    cv.addEventListener('click', (e) => { const hv = hit(e); if (!hv) return;
      if (W.data) { if (hv.on) { W.cap = hv.name; $('#w-cap').value = hv.name; renderRows(); renderDetail(); } return; }
      if (hv.col === 0 || hv.name === 'WEB') return; if (hv.r0.up === false) { toast(`${hv.name} is offline right now (churn)`); return; }
      const m = W.mesh, col = hv.col - 1; if (m.pick.includes(hv.name) && m.pick[col] !== hv.name) { toast('a relay can appear only once in a path'); return; }
      m.pick[col] = hv.name; W.mesh = { hops: m.hops, pick: m.pick, spin: null }; W.sel = m.pick.filter(Boolean).length === m.hops ? { id: 'custom', hops: m.hops, path: m.pick.slice() } : null; renderPaths(); });
    $('#w-hops').addEventListener('change', () => { const v = $('#w-hops').value; if (v !== 'random' && !W.data) { W.mesh = { hops: +v, pick: Array(+v).fill(null), spin: null }; W.sel = null; renderPaths(); } });
    setMode(); loadTopo().then(() => { W.mesh = { hops: 4, pick: [null, null, null, null], spin: null }; }).catch(() => {});
    lab('walk_paths', {}).then((r) => { const dl = $('#w-dl'); dl.textContent = ''; Object.entries(r.files).forEach(([k, v]) => dl.append(el('option', { value: k, text: `${k} (${v} B)` }))); }).catch(() => {});
    setInterval(() => { if (!W.data && document.visibilityState === 'visible') loadTopo(); }, 15000);
  }
  MODS.walk = { card: 'm-walk', run: async () => { await loadTopo(); $('#w-hops').value = '4'; await wAuto(); $('#w-mode').value = 'text'; setMode(); await wPrep(); await wStep(9999); } };

  /* ================================================================ 14 · Part A vs Part B */
  function barPairs(c, labels, a, b, o) {
    const { x, w, h } = fit(c), pad = 44, bw = (w - pad - 10) / labels.length, mx = o.max || Math.max(1e-9, ...a, ...b);
    x.font = FONT; x.textAlign = 'center'; x.fillStyle = C.dim; x.fillText(o.title, w / 2, 14);
    labels.forEach((lb, i) => { const x0 = pad + i * bw; [[a[i], C.amber], [b[i], C.cyan]].forEach(([v, col], k) => { if (v == null) return; const hh = (h - 74) * v / mx;
      x.fillStyle = col; x.fillRect(x0 + bw * (.15 + k * .36), h - 24 - hh, bw * .32, hh); x.fillStyle = C.txt; x.fillText(o.fmt(v), x0 + bw * (.31 + k * .36), h - 28 - hh); });
      x.fillStyle = C.dim; x.fillText(lb, x0 + bw / 2, h - 8); });
    x.textAlign = 'left'; x.fillStyle = C.amber; x.fillText('■ real Tor (Part A)', pad, 30); x.fillStyle = C.cyan; x.fillText('■ OnionSim (Part B)', pad + 150, 30);
  }
  async function loadAB() {
    const r = await lab('measured', { kind: 'partA' });
    if (!r.available) { $('#ab-info').textContent = 'not measured yet on this machine'; const how = $('#ab-how'); how.hidden = false;
      how.textContent = 'Start Part A (Chutney) and Part B, then run:\n  sudo -E bash partA_chutney/scripts/run_compare.sh   (set CHUTNEY_PATH first)\nor directly:\n  sudo python3 partA_chutney/scripts/compare_with_partB.py --chutney-client-dir $CHUTNEY_DATA_DIR/nodes/011c --tor-socks 127.0.0.1:9011 --run-dir partB_onionsim/run'; return; }
    const d = r.data, ks = ['50', '100', '250', '500'];
    barPairs($('#ab-lat'), ks.map((k) => k + ' KB'), ks.map((k) => d.latency.tor[k].total_ms_median), ks.map((k) => d.latency.onionsim[k].total_ms_median), { title: 'MEDIAN DOWNLOAD TIME (ms)', fmt: (v) => Math.round(v) });
    const wt = d.wf.tor, wo = d.wf.onionsim;
    barPairs($('#ab-wf'), ['kNN', 'neural', 'random guess'], [wt.accuracy, wt.accuracy_mlp, wt.baseline], [wo.accuracy, wo.accuracy_mlp, wo.baseline], { title: 'WEBSITE FINGERPRINTING ACCURACY', fmt: (v) => Math.round(v * 100) + '%', max: 1 });
    $('#ab-info').textContent = `${d.tor_version} · measured ${d.when} · Part B: ${d.partB_network.relays || '?'} relays + ${d.partB_network.exits || '?'} exits, geo ${d.partB_network.geo || '?'} · WF traces: Tor ${wt.traces}, OnionSim ${wo.traces}`; const how = $('#ab-how'); how.hidden = false; how.textContent = d.notes || '';
    markDone('ab'); mascot('Real Tor and OnionSim, measured side by side.');
  }
  MODS.ab = { card: 'm-ab', run: loadAB };

  /* ================================================================ 12 · red-team arena */
  const A = { net: null, bad: new Set(), pos: [], res: null, hover: null, budget: 200 };
  const spent = () => (A.net ? A.net.relays.filter((r) => A.bad.has(r.name)).reduce((t, r) => t + r.bw, 0) : 0);
  function drawArena() {
    const c = $('#a-map'); const { x, w, h } = fit(c); A.pos = []; if (!A.net) return;
    const R = A.net.relays, mx = Math.max(...R.map((r) => r.bw)), rad = (r) => 7 + Math.sqrt(r.bw / mx) * 17;
    const bands = [['ENTRY GUARDS', R.filter((r) => r.guard)], ['MIDDLE-ONLY', R.filter((r) => !r.guard && !r.exit)], ['EXITS', R.filter((r) => r.exit)]].filter((b) => b[1].length);
    const bh = (h - 16) / bands.length; x.textAlign = 'left'; x.font = FONT;
    bands.forEach(([label, rs], bi) => {
      const y = 10 + bi * bh + bh / 2 + 6; x.fillStyle = C.dim; x.textAlign = 'left'; x.font = FONT; x.fillText(label, 8, 22 + bi * bh); const per = Math.max(1, Math.ceil(rs.length / (bh > 110 ? 2 : 1))), rows = Math.ceil(rs.length / per);
      rs.forEach((r, i) => { const col = i % per, row = Math.floor(i / per); const px = 90 + (col + .5) * ((w - 120) / per), py = y + (row - (rows - 1) / 2) * 38 - (rows > 1 ? 0 : 0); A.pos.push({ r, px, py, rr: rad(r) });
        const isBad = A.bad.has(r.name), pulse = isBad ? 2 + Math.sin(performance.now() / 200) * 2 : 0;
        x.save(); x.shadowColor = isBad ? C.red : C.cyan; x.shadowBlur = isBad ? 18 : 8; x.fillStyle = isBad ? C.red : C.panel; x.strokeStyle = isBad ? C.red : (r.exit ? C.amber : C.cyan); x.lineWidth = 2.5;
        x.beginPath(); x.arc(px, py, rad(r) + pulse, 0, 7); x.fill(); x.stroke(); x.restore();
        x.fillStyle = isBad ? '#fff' : C.txt; x.textAlign = 'center'; x.font = '700 9px ui-monospace,Menlo,monospace'; x.fillText(isBad ? '☠' : r.name.slice(0, 5), px, py + 3); });
    });
    if (A.hover) { const p = A.hover; x.font = FONT; const t = `${p.r.name} · bw ${p.r.bw.toFixed(0)} (cost) · ${p.r.exit ? 'exit' : p.r.guard ? 'guard' : 'middle'} · ${p.r.country}`; const tw = x.measureText(t).width + 14, tx = Math.min(w - tw - 4, Math.max(4, p.px - tw / 2));
      x.fillStyle = C.panel; x.strokeStyle = C.cyan; x.lineWidth = 1.5; x.fillRect(tx, p.py - p.rr - 28, tw, 20); x.strokeRect(tx, p.py - p.rr - 28, tw, 20); x.fillStyle = C.txt; x.textAlign = 'left'; x.fillText(t, tx + 7, p.py - p.rr - 14); }
    const sp = spent(), bw2 = w - 24; x.fillStyle = C.grid; x.fillRect(12, h - 9, bw2, 5); x.fillStyle = sp > A.budget ? C.red : C.lime; x.fillRect(12, h - 9, Math.min(1, sp / A.budget) * bw2, 5);
    $('#a-info').textContent = `compromised ${A.bad.size} relays · cost ${sp.toFixed(0)} / ${A.budget}`;
  }
  (function arenaLoop() { if ($('#a-map') && document.visibilityState === 'visible') drawArena(); requestAnimationFrame(arenaLoop); })();
  async function loadNet() {
    const kind = $('#a-net').value; A.budget = +$('#a-b').value; A.bad.clear(); A.res = null;
    A.net = await lab('arena_net', { network: kind, budget: A.budget }); $('#a-curve').dataset.h = $('#a-curve').dataset.h || '210'; drawArenaCurve();
    ['#a-k1', '#a-k2', '#a-k3'].forEach((k) => { $(k).textContent = '–'; });
  }
  function drawArenaCurve() {
    const c = $('#a-curve'); if (!A.res) { const { x, w, h } = fit(c); x.fillStyle = C.dim; x.font = FONT; x.textAlign = 'center'; x.fillText('click relays (or use the auto-attacker), then launch', w / 2, h / 2); return; }
    const k = A.res.curve; lineChart(c, k.x, [{ ys: k.deanonymised, color: C.red, fill: true }, { ys: k.guard_exposed, color: C.amber }], { ymax: 1, fmtY: (v) => pct(v, 0), xunit: 'd' });
  }
  function arenaBody() { return { network: $('#a-net').value, budget: A.budget, compromised: [...A.bad], guard_mode: $('#a-gm').value, hops: +$('#a-h').value, https_frac: +$('#a-https').value / 100, p_corr: +$('#a-pc').value / 100, users: 1500, days: 90 }; }
  async function arenaLive() {
    const b = arenaBody(); const st = await lab('arena_live_start', { ...b, users: +$('#a-users').value, days: +$('#a-days').value });
    $('#src-arena').textContent = 'LIVE · REAL CIRCUITS ON THE RUNNING NETWORK'; $('#src-arena').className = 'src live';
    for (;;) { await sleep(1200); const j = await lab('measure_job', { job: st.job }); $('#a-live-info').textContent = `live run: ${j.msg || ''} (${j.elapsed_s}s)`;
      if (j.status === 'done') return j.result; if (j.status === 'error') throw new Error(j.error); }
  }
  async function arenaLaunch() {
    const btn = $('#a-go'); busy(btn, true);
    try {
      if (!A.net) await loadNet(); if (!A.bad.size) { toast('compromise at least one relay (click a circle)'); return; }
      const live = $('#a-net').value === 'live';
      if (!live) { $('#src-arena').textContent = 'REAL PATH SELECTION · SIMULATED USERS'; $('#src-arena').className = 'src model'; }
      const r = live ? await arenaLive() : await lab('arena_play', arenaBody()); A.res = r; const n = r.curve.x.length;
      if (live) $('#a-live-info').textContent = `LIVE: ${r.circuits_ok}/${r.circuits} real circuits ok · ${r.both_ends_bad} had guard+exit compromised · correlation success ${pct(r.params.p_corr, 0)} (${r.params.p_corr_source}) · ${r.distinct_guards_per_user} guards/user · ${r.elapsed_s}s`;
      await tween(1500, (k) => { const u = Math.max(2, Math.round(ease(k) * n)); lineChart($('#a-curve'), r.curve.x, [{ ys: r.curve.deanonymised, color: C.red, fill: true }, { ys: r.curve.guard_exposed, color: C.amber }], { ymax: 1, fmtY: (v) => pct(v, 0), xunit: 'd', upto: u }); });
      drawArenaCurve(); $('#a-k1').textContent = pct(r.deanonymised, 0); $('#a-k2').textContent = pct(r.guard_exposed, 0); $('#a-k3').textContent = live ? `${r.both_ends_bad}/${r.circuits_ok}` : `${(r.p_guard * 100).toFixed(1)}% × ${(r.p_exit * 100).toFixed(1)}%`; $('#a-k3').nextElementSibling.textContent = live ? 'REAL CIRCUITS WITH GUARD + EXIT BAD' : 'P(GUARD) × P(EXIT)';
      mascot(r.deanonymised > .5 ? `${pct(r.deanonymised, 0)} of users unmasked. Change the defence!` : `Only ${pct(r.deanonymised, 0)} caught. The defence holds!`); if (r.deanonymised > .5) sfx('ドーン!'); markDone('arena');
    } finally { busy(btn, false); }
  }
  async function arenaAuto() { if (!A.net) await loadNet(); A.budget = +$('#a-b').value; const n = await lab('arena_net', { network: $('#a-net').value, budget: A.budget }); A.net = n; A.bad = new Set(n.greedy); mascot('Auto-attacker picked the best relays for your budget.'); }
  async function arenaDuel() {
    const btn = $('#a-duel'); busy(btn, true);
    try { const d = await lab('arena_duel', { network: $('#a-net').value, budget: +$('#a-b').value }); const box = $('#a-duelbox'); box.textContent = '';
      for (const r of d.rows) { box.append(el('span', { text: `${r.guard_mode} · ${r.hops} hops` }), el('div', { class: 'bar' }, el('i', { style: `width:${r.deanonymised * 100}%;background:${r.deanonymised > .5 ? C.red : C.lime}` })), el('span', { text: pct(r.deanonymised, 0) })); }
      box.append(el('span', { style: 'grid-column:1/-1;color:var(--dim)', text: 'More hops never helps against guard+exit adversaries; the guard policy does.' })); markDone('arena'); }
    finally { busy(btn, false); }
  }
  async function renderBoard(rows) { const ol = $('#a-board'); ol.textContent = ''; if (!rows.length) ol.append(el('li', { class: 'info', text: 'no scores yet: be the first' })); rows.slice(0, 8).forEach((r) => ol.append(el('li', { class: 'info' }, el('b', { text: r.name }), `  ${pct(r.deanonymised, 0)} · budget ${r.budget} · ${r.defence}`))); }
  async function arenaSubmit() { const btn = $('#a-submit'); busy(btn, true); try { if (!A.bad.size) { toast('nothing to submit'); return; } const r = await lab('arena_submit', { ...arenaBody(), name: $('#a-name').value || 'anon' }); renderBoard(r.board); mascot('Score submitted!'); } finally { busy(btn, false); } }
  function wireArena() {
    const cv = $('#a-map'); const hit = (e) => { const b = cv.getBoundingClientRect(), mx = e.clientX - b.left, my = e.clientY - b.top; return A.pos.find((p) => Math.hypot(p.px - mx, p.py - my) <= p.rr + 3); };
    cv.addEventListener('mousemove', (e) => { A.hover = hit(e) || null; }); cv.addEventListener('mouseleave', () => { A.hover = null; });
    cv.addEventListener('click', (e) => { const p = hit(e); if (!p) return; if (A.bad.has(p.r.name)) A.bad.delete(p.r.name); else if (spent() + p.r.bw <= A.budget + 1e-6) A.bad.add(p.r.name); else { toast('over budget: raise the budget or free another relay'); sfx('ブブー'); } });
    const safe = (fn) => () => fn().catch((e) => toast(e.message));
    $('#a-go').addEventListener('click', safe(arenaLaunch)); $('#a-auto').addEventListener('click', safe(arenaAuto)); $('#a-clear').addEventListener('click', () => { A.bad.clear(); A.res = null; drawArenaCurve(); });
    $('#a-duel').addEventListener('click', safe(arenaDuel)); $('#a-submit').addEventListener('click', safe(arenaSubmit));
    $('#a-net').addEventListener('change', () => { const v = $('#a-net').value; $('#a-b').value = v === 'lab' ? 200 : 100; $('#a-live').hidden = v !== 'live'; syncArena(); loadNet().catch((e) => toast(e.message)); });
    ['a-b', 'a-https', 'a-pc'].forEach((id) => $('#' + id).addEventListener('input', syncArena)); syncArena();
    loadNet().then(() => lab('arena_board').then((b) => renderBoard(b.board))).catch(() => {});
  }
  function syncArena() { $('#a-bo').textContent = $('#a-b').value; $('#a-ho').textContent = $('#a-https').value + '%'; $('#a-po').textContent = $('#a-pc').value + '%'; A.budget = +$('#a-b').value; }
  MODS.arena = { card: 'm-arena', run: async () => { await loadNet(); await arenaAuto(); await arenaLaunch(); } };

  /* ================================================================ measured (real) attacks */
  function bars(box, title, rows, series, baseline, srcNote) {
    box.hidden = false; box.textContent = '';
    box.append(el('h4', {}, el('span', { text: '★ ' + title }), el('span', { class: 'src live', style: 'position:static', text: 'MEASURED' }), el('span', { style: 'color:var(--dim);font-weight:600', text: srcNote })));
    const g = el('div', { class: 'bars' });
    for (const r of rows) {
      g.append(el('span', { class: 't', text: r.label }));
      const col = el('div'); for (const sr of series) { const bar = el('div', { class: 'bar' }, el('i', { style: `width:0;background:${C[sr.color]}` })); col.append(bar); setTimeout(() => { bar.firstChild.style.width = Math.max(1, r[sr.key] * 100) + '%'; }, 50); } g.append(col);
      g.append(el('span', { text: series.map((sr) => `${sr.name} ${(r[sr.key] * 100).toFixed(0)}%`).join(' · ') + (r.extra ? '\n' + r.extra : '') }));
    }
    box.append(g, el('div', { style: 'margin-top:8px;font:11px var(--mono);color:var(--dim)', text: (baseline != null ? `random guess = ${(baseline * 100).toFixed(0)}%   ·   ` : '') + series.map((sr) => sr.name).join(' / ') }));
  }
  function showPowMeasured(d) {
    const R = d.results;
    bars($('#p-meas'), 'ONION SERVICE UNDER A REAL FLOOD', R.map((r) => ({ label: r.label, ok: r.legit.success_rate,
      extra: `${r.legit.success}/${r.legit.attempts} users · median ${r.legit.latency_ms_median ? (r.legit.latency_ms_median / 1000).toFixed(1) + ' s' : '–'} · bots ${r.bots.intro_rate}/s${r.effort_peak ? ' · effort ' + r.pow_effort + '→' + r.effort_peak + ' bits' : ''}` })),
      [{ key: 'ok', name: 'users connected', color: 'lime' }], null, `${d.service_workers} rendezvous workers · ${d.seconds_per_scenario}s each`);
    const sc = R.filter((r) => r.timeline && r.timeline.length > 2 && r.flood);
    const cv = $('#p-live'); if (!sc.length) { cv.hidden = true; return; } cv.hidden = false;
    const n = Math.max(...sc.map((r) => r.timeline.length)), xs = Array.from({ length: n }, (_, i) => i);
    const cols = [C.red, C.lime, C.violet], emax = 22;
    lineChart(cv, xs, sc.map((r, i) => ({ ys: xs.map((k) => (r.timeline[k] || r.timeline[r.timeline.length - 1]).effort), color: cols[i % 3], fill: i === 2 })), { ymax: emax, fmtY: (v) => Math.round(v) + ' b', xunit: 's' });
    const last = R[R.length - 1], solve = R.find((r) => r.bots_solve);
    $('#p-live-note').textContent = `Suggested PoW effort (bits) published by the service, per second: ${sc.map((r, i) => ['red', 'green', 'violet'][i] + ' = ' + r.label).join(' · ')}. Free spam never raises the price; paying bots do. ` +
      (solve ? `Solving bots paid ${(solve.bots.hashes / 1e6).toFixed(1)} M hashes (${(d.hashrate_per_core / 1e6).toFixed(2)} M/s per core here); the service raised the effort to ${solve.effort_peak} bits.` : '') + ` Measured ${d.when}.`;
    if (last) mascot('A real flood, real users. Look how PoW changes who gets in!');
  }
  function showMeasured(kind, d) {
    if (kind === 'wf' && d.results.length > 1) { const a0 = d.results[0], z = d.results[d.results.length - 1]; $('#w-note').textContent = `Measured: the heaviest defence moves kNN ${Math.round(a0.accuracy * 100)}% → ${Math.round(z.accuracy * 100)}% but the neural attacker stays at ${Math.round(z.accuracy_mlp * 100)}%, for +${Math.round(z.bandwidth_overhead * 100)}% traffic and +${Math.round(z.latency_overhead * 100)}% load time. Open world is harder for the attacker: many unseen sites get mistaken for monitored ones (FPR ${Math.round((a0.open_world || {}).fpr * 100 || 0)}%).`; }
    if (kind === 'wf') bars($('#w-meas'), 'WEBSITE FINGERPRINTING ON REAL CELLS', d.results.map((r) => ({ label: r.defence, knn: r.accuracy, mlp: r.accuracy_mlp, extra: `+${Math.round(r.bandwidth_overhead * 100)}% cells · ${r.latency_overhead >= 0 ? '+' : ''}${Math.round(r.latency_overhead * 100)}% time${r.open_world ? ` · open world TPR ${Math.round(r.open_world.tpr * 100)}% FPR ${Math.round(r.open_world.fpr * 100)}%` : ''}` })),
      [{ key: 'knn', name: 'kNN', color: 'cyan' }, { key: 'mlp', name: 'neural', color: 'mag' }], d.results[0].baseline, `${d.classes.length} pages × ${d.per_class} loads`);
    else if (kind === 'pow') showPowMeasured(d);
    else bars($('#t-meas'), 'TIMING ATTACK ON REAL CAPTURED PACKETS', d.results.map((r) => ({ label: r.label, top1: r.top1, top3: r.top3, extra: `${r.n_flows} flows · +${Math.round(r.bandwidth_overhead * 100)}% bandwidth` })),
      [{ key: 'top1', name: 'top-1', color: 'red' }, { key: 'top3', name: 'top-3', color: 'amber' }], d.results[0].baseline, 'AF_PACKET sniffer, lagged Pearson');
  }
  async function loadMeasured(kind) {
    const r = await lab('measured', { kind }); if (!r.available) { toast('no saved measurement yet; use Re-measure'); return; }
    showMeasured(kind, r.data); MODS[kind].meas = r.data; sfx('ドン!'); if (kind !== 'pow') mascot(kind === 'wf' ? 'These are REAL cells, not a model!' : 'Real packets, real attack. Honest numbers!'); markDone(kind); return r.data;
  }
  async function remeasure(kind, btn) {
    busy(btn, true); const holder = $(kind === 'wf' ? '#w-meas' : kind === 'pow' ? '#p-meas' : '#t-meas'); holder.hidden = false; holder.textContent = '';
    const p = el('div', { class: 'prog' }, el('i')); holder.append(el('h4', { text: 'MEASURING LIVE … do not close this page' }), p);
    try {
      const st = await lab('measure_start', { kind }); const t0 = Date.now();
      for (;;) { await sleep(3000); const j = await lab('measure_job', { job: st.job }); p.firstChild.style.width = Math.min(95, (j.progress != null ? j.progress : (Date.now() - t0) / 1000 / st.eta_s) * 100) + '%'; if (j.msg) holder.firstChild.textContent = 'MEASURING LIVE · ' + j.msg;
        if (j.status === 'done') { showMeasured(kind, j.result); break; } if (j.status === 'error') throw new Error(j.error); }
    } catch (e) { toast(e.message); holder.hidden = true; } finally { busy(btn, false); }
  }
  function redrawAll() {
    drawFP(); drawTiming(); drawJourney();
    drawArenaCurve(); drawWalk(); if (powData) drawPow(powData); if (MODS.wf.last) drawWF(MODS.wf.last); if (MODS.guard.last) drawGuard(MODS.guard.last);
  }

  /* ================================================================ live events + status */
  const live = { cells: 0, circ: new Set(), alerts: 0 };
  function feed(cls, text) { const f = $('#feed'); f.prepend(el('div', { class: cls, text: new Date().toLocaleTimeString('en-GB') + '  ' + text })); while (f.children.length > 8) f.lastChild.remove(); }
  function connectEvents() {
    const es = new EventSource('/events');
    es.addEventListener('cell', () => { live.cells++; $('#chip-cells').textContent = 'CELLS ' + live.cells; });
    es.addEventListener('circuit', (e) => { const d = JSON.parse(e.data); if (d.state !== 'closed') { if (!live.circ.has(d.id)) { feed('c', `circuit ${d.id} ${d.path.join(' → ')}`); } live.circ.add(d.id); $('#chip-circ').textContent = 'CIRCUITS ' + live.circ.size; } });
    es.addEventListener('alert', (e) => { const d = JSON.parse(e.data); live.alerts++; $('#chip-alert').textContent = 'ALERTS ' + live.alerts; feed('a', `${d.kind.toUpperCase()} ${d.node || ''} ${d.detail}`); });
  }
  async function pollStatus() {
    try { const s = await api('/api/lab/status'); const c = $('#chip-net'); c.className = 'chip ' + (s.network_up ? 'on' : 'off'); c.innerHTML = ''; c.append(el('span', { class: 'dot' }), s.network_up ? 'NETWORK LIVE' : 'NETWORK OFF · MODEL MODE'); }
    catch { /* dashboard restarting */ }
  }

  /* ================================================================ cinematic */
  const voice = { on: true };
  function say(text) { if (!voice.on || !('speechSynthesis' in window)) return Promise.resolve(); speechSynthesis.cancel();
    return new Promise((res) => { const u = new SpeechSynthesisUtterance(text); u.rate = 1.02; u.onend = res; u.onerror = res; speechSynthesis.speak(u); setTimeout(res, 14000); }); }
  const CINE = { on: false, skip: false };
  const SCENES = [
    { h: 'Tor, attacked. Tor, defended.', l: 'This is a private Tor network running entirely on your loopback address. Nothing here touches the real internet.', run: async () => { scrollTo({ top: 0, behavior: 'smooth' }); await sleep(1200); } },
    { h: 'Layers on layers', l: () => 'Your message is wrapped in one layer of encryption per hop, three to six hops, chosen at random. Each relay peels exactly one. The guard knows you. The exit knows the website. Nobody knows both.', mod: 'journey', run: runJourney },
    { h: 'Attack one: timing', l: () => { const t = tHist[0], z = tHist[tHist.length - 1]; return t ? `Even with perfect encryption, matching traffic bursts at both ends links you to your site. ${t.accuracy.toFixed(0)} percent of users are matched. Padding and delay push it down to ${z.accuracy.toFixed(0)} percent, at a real cost.` : 'Matching traffic bursts at both ends links you to your site.'; }, mod: 'timing', run: MODS.timing.run },
    { h: 'Red team: you are the adversary', l: () => { const r = A.res; if (!r) return ''; const gm = (r.params && r.params.guard_mode) || $('#a-gm').value; return `The attacker buys relays with a fixed budget. Here the defender uses ${gm === 'random' ? 'a new random guard for every circuit' : 'a pinned guard'}, and ${pct(r.deanonymised, 0)} of users are unmasked. Random guards hand the attacker almost everyone over time; a pinned guard turns it into one lucky draw per user. Adding hops changes nothing.`; }, mod: 'arena', run: MODS.arena.run },
    { h: 'Reality check: real packets', l: () => { const m = MODS.timing.meas; if (!m) return ''; const a = m.results[0], z = m.results[m.results.length - 1]; return `Not a model any more. We sniffed real packets on loopback and ran the correlation attack. Undefended: ${(a.top1 * 100).toFixed(0)} percent top-one, against ${(a.baseline * 100).toFixed(0)} percent for random guessing. With the heaviest shaping it is ${(z.top1 * 100).toFixed(0)} percent top-one and ${(z.top3 * 100).toFixed(0)} percent top-three, for ${Math.round(z.bandwidth_overhead * 100)} percent extra bandwidth. Noisy, honest numbers.`; }, mod: 'timing', run: () => loadMeasured('timing') },
    { h: 'The fix: sticky guards', l: () => { const g = MODS.guard.last; return g ? `If your client picks a random guard for every circuit, an attacker with ${Math.round((g.params.f_guard || .05) * 100)} percent of the relays de-anonymises ${pct(g.headline.random_deanonymised, 0)} of users within a year. Pin one guard, and it falls to ${pct(g.headline.sticky1_deanonymised, 0)}.` : ''; }, mod: 'guard', run: runGuard },
    { h: 'Attack two: the human mistake', l: () => 'Alice logs in over plain HTTP through a malicious exit. The exit reads her username and password in clear text, and even rewrites the page. Over HTTPS, it sees only ciphertext.', mod: 'human', run: runHuman },
    { h: 'Catching the evil exit', l: () => 'A scanner fetches the same page over HTTP and HTTPS through every exit and compares hashes. The liar is caught and blacklisted.', mod: 'badexit', run: runBadexit },
    { h: 'An opsec firewall', l: () => 'The client inspects every request before it enters a circuit. A password over HTTP is blocked on the spot.', mod: 'opsec', run: MODS.opsec.run },
    { h: 'Apps outside Tor', l: () => 'Anything that skips the proxy shows your real address. Through the SOCKS front door, the server only ever sees an exit relay.', mod: 'leak', run: runLeak },
    { h: 'Everyone looks the same', l: () => 'Fonts, screen size and language make every browser unique. Uniform headers collapse forty unique users into a single fingerprint.', mod: 'fpr', run: MODS.fpr.run },
    { h: 'Attack three: website fingerprinting', l: () => { const d = MODS.wf.last; if (!d) return ''; const n = d.results.find((r) => r.defence === 'none'), b = d.results.reduce((a, r) => (r.accuracy < a.accuracy ? r : a)); return `In a synthetic model an observer guesses the page from packet sizes alone: ${pct(n.accuracy, 0)} accuracy. Cheap padding does almost nothing. Only a heavy constant-rate tunnel helps: ${pct(b.accuracy, 0)}, for ${Math.round(b.bandwidth_overhead * 100)} percent more bandwidth. We show the honest numbers.`; }, mod: 'wf', run: runWF },
    { h: 'Reality check: real cells', l: () => { const m = MODS.wf.meas; if (!m) return ''; const a = m.results[0], z = m.results[m.results.length - 1]; return `Same attack on real OnionSim cells. A kNN guesses the page ${(a.accuracy * 100).toFixed(0)} percent of the time, a small neural network ${(a.accuracy_mlp * 100).toFixed(0)}. With the heaviest padding and delay the kNN drops to ${(z.accuracy * 100).toFixed(0)} percent, but the neural attacker still gets ${(z.accuracy_mlp * 100).toFixed(0)}, and the user pays ${Math.round(z.bandwidth_overhead * 100)} percent more traffic. Padding slows the weak attacker, not the strong one.`; }, mod: 'wf', run: () => loadMeasured('wf') },
    { h: 'Attack four: flooding a hidden service', l: () => { const d = MODS.pow.last, m = MODS.pow.meas; const live = m && m.results ? (() => { const f = m.results.find((r) => r.key === 'flood'), p = m.results.find((r) => r.key === 'flood+pow'); return f && p ? ` On the live network we measured it: with the flood and no puzzle, ${pct(f.legit.success_rate, 0)} of honest users got in; with proof of work, ${pct(p.legit.success_rate, 0)}.` : ''; })() : ''; return d ? `In the queue model a flood leaves users with ${pct(d.off.summary.legit_success_during_attack, 0)} success, and a proof of work puzzle restores ${pct(d.on.summary.legit_success_during_attack, 0)}. The puzzle costs a visitor milliseconds and an attacker everything.${live}` : ''; }, mod: 'pow', run: runPow },
    { h: 'Fourteen labs. Zero public Tor.', l: () => 'Seven features, five real-world problems, one private network. Every number you saw was computed live on loopback.', run: async () => { $('#board').scrollIntoView({ behavior: 'smooth', block: 'center' }); await sleep(1500); } },
  ];
  async function startCine() {
    if (CINE.on) return; CINE.on = true; CINE.skip = false; const root = $('#cine'); root.classList.add('on'); document.body.style.overflow = 'hidden'; document.body.classList.add('cine-on');
    try {
      for (let i = 0; i < SCENES.length && CINE.on; i++) {
        const s = SCENES[i]; CINE.skip = false; $('#c-p').style.width = ((i + 1) / SCENES.length) * 100 + '%';
        $('#c-n').textContent = `SCENE ${String(i + 1).padStart(2, '0')} / ${SCENES.length}`; $('#c-h').textContent = s.h; root.classList.add('hit'); setTimeout(() => root.classList.remove('hit'), 1600); sfx(['ドドド', 'バーン!', 'ゴゴゴ', 'キラッ'][i % 4], innerWidth * .5 - 90, innerHeight * .28); $('#c-l').textContent = typeof s.l === 'function' && !s.mod ? s.l() : (i === 0 ? s.l : '…');
        if (s.mod) { $$('.card.focus').forEach((c) => c.classList.remove('focus')); const n = $('#' + MODS[s.mod].card); n.scrollIntoView({ behavior: 'smooth', block: 'start' }); n.classList.add('focus'); await sleep(900); }
        const run = (async () => { try { await s.run(); } catch (e) { toast(s.h + ': ' + e.message); } })(); await run;
        const line = typeof s.l === 'function' ? s.l() : s.l; $('#c-l').textContent = line; mascot(s.h + '!', 3500);
        const speak = say(line); const min = sleep(Math.max(3500, line.split(' ').length * 330));
        await Promise.race([Promise.all([speak, min]), new Promise((r) => { const iv = setInterval(() => { if (CINE.skip || !CINE.on) { clearInterval(iv); r(); } }, 150); })]);
      }
    } finally { const completed = CINE.on; stopCine(); if (completed) markDone('cine'); }
  }
  function stopCine() { CINE.on = false; speechSynthesis && speechSynthesis.cancel(); $('#cine').classList.remove('on', 'hit'); document.body.style.overflow = ''; document.body.classList.remove('cine-on'); $$('.card.focus').forEach((c) => c.classList.remove('focus')); }

  /* ================================================================ wiring */
  function syncOut() { $('#o-fg').textContent = $('#g-f').value + '%'; $('#o-gd').textContent = $('#g-d').value; $('#o-wp').textContent = $('#w-n').value; $('#o-pa').textContent = $('#p-a').value; $('#o-tp').textContent = $('#t-p').value + '%'; $('#o-td').textContent = $('#t-d').value + 'ms'; }
  async function runAll() { const b = $('#btn-all'); busy(b, true); try { for (const k of ['journey', 'guard', 'timing', 'human', 'badexit', 'opsec', 'leak', 'fpr', 'wf', 'pow', 'arena', 'walk', 'ab']) { focusMod(k, false); try { await MODS[k].run(); } catch (e) { toast(k + ': ' + e.message); } } } finally { busy(b, false); } }
  function wire() {
    $('#j-go').addEventListener('click', () => runJourney().catch((e) => toast(e.message)));
    const safe = (fn) => () => fn().catch((e) => toast(e.message));
    $('#g-go').addEventListener('click', safe(runGuard)); $('#w-go').addEventListener('click', safe(runWF)); $('#p-go').addEventListener('click', safe(runPow)); $('#p-solve').addEventListener('click', safe(solvePuzzle));
    $('#t-go').addEventListener('click', safe(runTiming)); $('#t-sweep').addEventListener('click', safe(sweepTiming)); $('#h-go').addEventListener('click', safe(runHuman));
    $('#b-go').addEventListener('click', safe(runBadexit)); $('#l-go').addEventListener('click', safe(runLeak)); $('#o-go').addEventListener('click', safe(runOpsec));
    $('#f-go').addEventListener('click', safe(() => showFP(true))); $('#f-raw').addEventListener('click', safe(() => showFP(false)));
    $$('[data-preset]').forEach((b) => b.addEventListener('click', () => { $('#o-req').value = PRESET[b.dataset.preset]; runOpsec().catch((e) => toast(e.message)); }));
    $$('input[type=range]').forEach((r) => r.addEventListener('input', syncOut)); syncOut();
    $('#w-meas-go').addEventListener('click', safe(() => loadMeasured('wf'))); $('#t-meas-go').addEventListener('click', safe(() => loadMeasured('timing')));
    $('#p-meas-go').addEventListener('click', safe(() => loadMeasured('pow'))); $('#p-meas-re').addEventListener('click', (e) => remeasure('pow', e.currentTarget));
    $('#w-meas-re').addEventListener('click', (e) => remeasure('wf', e.currentTarget)); $('#t-meas-re').addEventListener('click', (e) => remeasure('timing', e.currentTarget));
    $('#m-svg').addEventListener('click', () => { const t = ['Ganbatte! Try the Cinematic demo!', 'Tor protects location, not careless typing.', 'HTTPS is your friend!', 'Sticky guards beat random guards!', 'Padding alone will not stop fingerprinting...']; mascot(t[Math.floor(Math.random() * t.length)]); });
    $('#btn-cine').addEventListener('click', startCine); $('#btn-cine2').addEventListener('click', startCine); $('#btn-all').addEventListener('click', runAll);
    $('#c-skip').addEventListener('click', () => { CINE.skip = true; }); $('#c-stop').addEventListener('click', () => { CINE.on = false; CINE.skip = true; });
    $('#btn-voice').addEventListener('click', (e) => { voice.on = !voice.on; e.currentTarget.textContent = voice.on ? '🔊 voice' : '🔇 muted'; if (!voice.on && 'speechSynthesis' in window) speechSynthesis.cancel(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && CINE.on) { CINE.on = false; CINE.skip = true; } });
    $$('canvas.c').forEach(fit); $('#o-req').value = PRESET.http; initDots(); drawFP(); drawTiming();
    addEventListener('resize', () => { drawFP(); drawTiming(); if (powData) drawPow(powData); if (MODS.wf.last) drawWF(MODS.wf.last); });
  }
  const HERO = { guard: false, wf: false, pow: false };
  async function heroMeasured() {
    const get = async (kind) => { try { const r = await lab('measured', { kind }); return r.available ? r.data : null; } catch (e) { return null; } };
    const [al, wf, pw] = await Promise.all([get('arena_live'), get('wf'), get('pow')]);
    const tag = (id) => { const sp = $(id).nextElementSibling; if (sp && !sp.dataset.m) { sp.dataset.m = 1; sp.textContent += ' · measured'; } };
    if (al && al.random && al.sticky) { HERO.guard = true; $('#s-guard').textContent = pct(al.random.deanonymised, 0); $('#s-guard2').textContent = pct(al.sticky.deanonymised, 0); tag('#s-guard'); tag('#s-guard2'); }
    if (wf && wf.results && wf.results[0]) { HERO.wf = true; $('#s-wf').textContent = pct(Math.max(wf.results[0].accuracy, wf.results[0].accuracy_mlp || 0), 0); tag('#s-wf'); }
    const fp = pw && pw.results && pw.results.find((r) => r.key === 'flood+pow');
    if (pw && !MODS.pow.meas) MODS.pow.meas = pw;
    if (wf && !MODS.wf.meas) MODS.wf.meas = wf;
    if (fp) { HERO.pow = true; $('#s-pow').textContent = pct(fp.legit.success_rate, 0); tag('#s-pow'); }
  }
  heroMeasured();
  buildThemes(); buildBoard(); wire(); wireArena(); wireWalk(); $('#ab-go').addEventListener('click', () => loadAB().catch((e) => toast(e.message))); $('#g-live-go').addEventListener('click', () => guardLive().catch((e) => toast(e.message))); setTimeout(() => mascot('Ohayo! Welcome to the OnionLab War Room!', 5000), 900); connectEvents(); pollStatus(); setInterval(pollStatus, 5000);
  const qs = new URLSearchParams(location.search);
  if (qs.get('cinematic') === '1') setTimeout(startCine, 800);
  if (qs.get('auto') === '1') setTimeout(runAll, 500);
})();

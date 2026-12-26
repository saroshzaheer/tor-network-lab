'use strict';
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const NS = 'http://www.w3.org/2000/svg';
  const S = (tag, attrs = {}, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (parent) parent.appendChild(e);
    return e;
  };
  const H = (tag, props = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else e.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c != null) e.append(c);
    return e;
  };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const clock = (ts) => new Date((ts || Date.now() / 1000) * 1000).toLocaleTimeString('en-GB');
  const CMD = { 1: 'CREATE', 2: 'CREATED', 3: 'RELAY', 4: 'DESTROY' };

  async function api(path, body) {
    const opt = body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
    const r = await fetch(path, opt);
    const j = await r.json().catch(() => ({ error: 'invalid server response' }));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }
  let toastTimer = 0;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
  }

  const state = {
    meta: {}, knowledge: {}, circuits: new Map(), spy: new Map(), selected: null, role: null,
    cells: 0, alerts: [], filter: 'all', corr: [], corrIds: new Set(), shown: null,
  };

  /* ================= PANEL 1 : topology ================= */
  const POS = {
    CLIENT: [70, 290], AUTH: [330, 52], HSDIR: [670, 52],
    R1: [270, 160], R2: [270, 260], R3: [270, 360], R4: [270, 460],
    R5: [470, 160], R6: [470, 260], R7: [470, 360], R8: [470, 460],
    X1: [680, 210], X2: [680, 370], WEB: [890, 190], ONION: [890, 430],
  };
  let gLinks, gPaths, gNodes;

  function buildTopo() {
    const svg = $('#topo');
    svg.replaceChildren();
    const defs = S('defs', {}, svg);
    const f = S('filter', { id: 'glow', x: '-60%', y: '-60%', width: '220%', height: '220%' }, defs);
    S('feGaussianBlur', { stdDeviation: '4', result: 'b' }, f);
    const mg = S('feMerge', {}, f);
    S('feMergeNode', { in: 'b' }, mg); S('feMergeNode', { in: 'SourceGraphic' }, mg);
    gLinks = S('g', {}, svg); gPaths = S('g', {}, svg); gNodes = S('g', {}, svg);
    const col1 = ['R1', 'R2', 'R3', 'R4'], col2 = ['R5', 'R6', 'R7', 'R8'];
    const link = (a, b) => S('line', { class: 'link', x1: POS[a][0], y1: POS[a][1], x2: POS[b][0], y2: POS[b][1] }, gLinks);
    col1.forEach((a) => link('CLIENT', a));
    col1.forEach((a) => col2.forEach((b) => link(a, b)));
    col2.forEach((a) => ['X1', 'X2'].forEach((b) => link(a, b)));
    ['X1', 'X2'].forEach((x) => link(x, 'WEB'));
    col2.forEach((a) => link(a, 'ONION'));
    link('AUTH', 'HSDIR');
    for (const id of Object.keys(POS)) drawNode(id);
  }

  function drawNode(id) {
    const m = state.meta[id], [x, y] = POS[id];
    const g = S('g', { class: `node k-${m.kind}`, 'data-id': id, transform: `translate(${x},${y})`, tabindex: '0', role: 'button', 'aria-label': `${m.label} ${m.addr}` }, gNodes);
    const round = m.kind === 'relay' || m.kind === 'exit';
    if (round) S('circle', { r: m.kind === 'exit' ? 28 : 24, class: 'shape' }, g);
    else S('rect', { x: -50, y: -20, width: 100, height: 40, rx: 9, class: 'shape' }, g);
    S('text', { 'text-anchor': 'middle', y: round ? 4 : 4 }, g).textContent = m.label;
    if (round) S('text', { 'text-anchor': 'middle', y: m.kind === 'exit' ? 46 : 42, class: 'sub' }, g).textContent = m.addr.split(':')[0];
    g.addEventListener('click', () => select(id));
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(id); } });
  }

  const nodeEl = (id) => $(`.node[data-id="${id}"]`, gNodes);
  function pulseNode(id) {
    const n = nodeEl(id);
    if (!n) return;
    n.classList.remove('pulse'); void n.getBoundingClientRect(); n.classList.add('pulse');
    setTimeout(() => n.classList.remove('pulse'), 520);
  }

  function drawCircuit(c) {
    removeCircuitEl(c.id, true);
    const g = S('g', { class: `circ ${c.kind === 'onion' ? 'oni' : 'ord'} ${c.state}`, 'data-id': c.id }, gPaths);
    const pts = c.path.map((n) => POS[n]);
    for (let i = 0; i < pts.length - 1; i++) {
      S('line', { class: 'seg', 'data-to': c.path[i + 1], x1: pts[i][0], y1: pts[i][1], x2: pts[i + 1][0], y2: pts[i + 1][1] }, g);
    }
    c.path.forEach((n, i) => {
      if (i === 0 || i === c.path.length - 1) return;
      const h = S('g', { class: 'hop', transform: `translate(${POS[n][0] + 22},${POS[n][1] - 22})` }, g);
      S('circle', { r: 8 }, h);
      S('text', { y: 3.5 }, h).textContent = String(i);
    });
    S('text', { class: 'clabel', x: (pts[0][0] + pts[1][0]) / 2, y: (pts[0][1] + pts[1][1]) / 2 - 6 }, g).textContent = c.id;
  }
  function removeCircuitEl(id, now) {
    const el = $(`.circ[data-id="${CSS.escape(id)}"]`, gPaths);
    if (!el) return;
    if (now) { el.remove(); return; }
    el.classList.add('closed');
    setTimeout(() => el.remove(), 1100);
  }

  function refreshNodes() {
    $$('.node', gNodes).forEach((n) => n.classList.remove('active'));
    for (const c of state.circuits.values()) c.path.forEach((p) => nodeEl(p) && nodeEl(p).classList.add('active'));
    $('#st-circ').textContent = String(state.circuits.size);
  }

  function nodeRoles(id) {
    const out = [];
    for (const c of state.circuits.values()) {
      const i = c.path.indexOf(id);
      if (i >= 0 && !out.some((r) => r.role === c.roles[i])) out.push({ role: c.roles[i], circ: c.id, kind: c.kind });
    }
    return out;
  }
  const baseRole = (id) => ({ client: 'client', authority: 'authority', hsdir: 'hsdir', web: 'web', onion: 'onion', relay: 'idle_relay', exit: 'idle_exit' })[state.meta[id].kind];

  function select(id) {
    state.selected = id; state.role = null; state.shown = null;
    $$('.node', gNodes).forEach((n) => n.classList.toggle('sel', n.dataset.id === id));
    renderInspector();
    renderSpy(true);
  }

  function renderInspector() {
    const id = state.selected;
    if (!id) return;
    $('#insp-empty').hidden = true; $('#insp-body').hidden = false;
    const m = state.meta[id];
    $('#insp-title').textContent = m.label;
    $('#insp-addr').textContent = m.addr;
    const roles = nodeRoles(id);
    const keys = roles.length ? roles.map((r) => r.role) : [baseRole(id)];
    if (!keys.includes(state.role)) state.role = keys[0];
    const chips = $('#insp-roles');
    chips.replaceChildren(...keys.map((r) => {
      const c = H('button', { class: 'chip' + (r === state.role ? ' on' : ''), type: 'button', text: (state.knowledge[r] || {}).title || r });
      c.addEventListener('click', () => { state.role = r; renderInspector(); });
      return c;
    }));
    const k = state.knowledge[state.role] || { knows: [], hidden: [] };
    $('#insp-knows').replaceChildren(...k.knows.map((t) => H('li', { text: t })));
    $('#insp-hidden').replaceChildren(...k.hidden.map((t) => H('li', { text: t })));
  }

  function hexDump(hex) {
    const bytes = hex.match(/../g) || [];
    const frag = document.createDocumentFragment();
    for (let off = 0; off < bytes.length; off += 16) {
      const row = H('div', { class: 'hrow' });
      row.append(H('span', { class: 'off', text: off.toString(16).padStart(4, '0') }));
      const part = (a, b, cls) => {
        const s = bytes.slice(Math.max(a, off), Math.min(b, off + 16));
        if (s.length) row.append(H('span', { class: cls, text: s.join(' ') + ' ' }));
      };
      part(0, 4, 'b-circ'); part(4, 5, 'b-cmd'); part(5, 1 << 20, 'b-pl');
      const asc = bytes.slice(off, off + 16).map((h) => { const v = parseInt(h, 16); return v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }).join('');
      row.append(H('span', { class: 'asc', text: asc }));
      frag.append(row);
    }
    return frag;
  }

  function renderSpy(force) {
    if (!state.selected) return;
    if (!force && $('#spy-freeze').checked) return;
    const list = state.spy.get(state.selected) || [];
    const ev = list[list.length - 1];
    const meta = $('#spy-meta'), dump = $('#spy-dump');
    if (!ev) { meta.textContent = 'no cells seen yet'; dump.replaceChildren(); return; }
    const b = ev.hex.match(/../g) || [];
    const cmd = b.length > 4 ? (CMD[parseInt(b[4], 16)] || '?') : '?';
    meta.textContent = `${clock(ev.ts)} ${ev.dir.toUpperCase()} circ=${ev.circ || '-'} CircID=0x${b.slice(0, 4).join('')} CMD=${cmd} digest=${ev.digest_ok ? 'MATCH' : 'no match'}${ev.note ? ' | ' + ev.note : ''}`;
    dump.replaceChildren(hexDump(ev.hex));
  }

  function setConn(on) {
    const p = $('#st-conn');
    p.textContent = on ? 'SSE live' : 'SSE offline';
    p.className = 'pill ' + (on ? 'on' : 'off');
  }

  /* ================= PANEL 2 : onion peeling ================= */
  const peel = { busy: false, last: null };
  const speedF = () => 1 / parseFloat($('#speed').value);

  function renderHex(pre, hex, full) {
    const b = hex.match(/../g) || [];
    const head = H('span', { class: 'b-circ', text: b.slice(0, 4).join(' ') });
    const cmd = H('span', { class: 'b-cmd', text: ' ' + (b[4] || '') + ' ' });
    let body;
    if (full) {
      const lines = [];
      for (let i = 5; i < b.length; i += 32) lines.push(b.slice(i, i + 32).join(' '));
      body = H('span', { class: 'b-pl', text: '\n' + lines.join('\n') });
    } else {
      body = H('span', { class: 'b-pl', text: b.slice(5, 45).join(' ') + (b.length > 45 ? ` … (+${b.length - 45} B, click to expand)` : '') });
    }
    pre.replaceChildren(head, cmd, body);
  }
  function setHex(pre, hex) {
    pre.dataset.hex = hex;
    renderHex(pre, hex, pre.classList.contains('open'));
  }
  async function scramble(pre, finalHex, ms) {
    const chars = '0123456789abcdef', n = 90, steps = Math.max(2, Math.round(ms / 45));
    for (let s = 0; s < steps; s++) {
      const keep = Math.floor((n * s) / steps);
      let tail = '';
      for (let i = keep; i < n; i++) tail += chars[(Math.random() * 16) | 0];
      renderHex(pre, finalHex.slice(0, keep) + tail, false);
      await sleep(45);
    }
    setHex(pre, finalHex);
  }
  function addStage(box, n, title, tagTxt, isPeel) {
    const pre = H('pre', { class: 'hex', title: 'click to expand / collapse' });
    pre.addEventListener('click', () => { pre.classList.toggle('open'); renderHex(pre, pre.dataset.hex || '', pre.classList.contains('open')); });
    const tag = H('span', { class: 'tag', text: tagTxt });
    const foot = H('div', { class: 'st-f' });
    const el = H('div', { class: 'stage' + (isPeel ? ' peel' : '') },
      H('div', { class: 'st-h' }, H('span', { class: 'st-n', text: n }), H('b', { text: title }), tag), pre, foot);
    box.append(el);
    el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    return { pre, tag, foot };
  }
  const setRing = (k, cls, on) => $(`#ring-${k}`).classList.toggle(cls, on);
  const moveDot = (i) => { $('#dot').style.left = `${10 + i * 20}%`; };

  async function playPeel(res) {
    const f = speedF(), w = (ms) => sleep(ms * f);
    const box = $('#stages');
    box.replaceChildren();
    ['K1', 'K2', 'K3'].forEach((k) => { setRing(k, 'on', false); setRing(k, 'peeled', false); });
    $('#recovered').hidden = true;
    $('#core-t').textContent = 'MSG';
    $$('.tk-node').forEach((n) => n.classList.remove('on'));
    moveDot(0); $('.tk-node[data-i="0"]').classList.add('on');
    const names = ['Guard', 'Middle', 'Exit'];
    $$('.tk-node span').forEach((s, i) => { s.textContent = i < 3 ? res.path[i + 1] : ''; });
    $('.tk-node[data-i="4"] span').textContent = 'WEB';
    $('#keys').replaceChildren(...res.keys.map((k) => H('li', { text: `${k.layer} ${k.node} Kf=${k.kf.slice(0, 16)}… Df=${k.df}` })));
    let n = 1;
    for (let i = 0; i < 4; i++) {
      const st = res.wrap[i];
      const title = i === 0 ? 'Plaintext (client builds RELAY DATA cell)' : st.label;
      const s = addStage(box, String(n++), title, i === 0 ? 'digest set for Exit' : 'AES-128-CTR', false);
      await scramble(s.pre, st.hex, 650 * f);
      if (i > 0) { setRing(st.layer, 'on', true); s.foot.textContent = `Client wraps with ${st.layer}: ciphertext changes, length stays 512 B.`; }
      else s.foot.textContent = `Message (${res.bytes} B${res.truncated ? ', truncated to 498 B' : ''}) + HMAC digest + random padding.`;
      await w(300);
    }
    pulseNode(res.path[0]);
    for (let i = 0; i < 3; i++) {
      const p = res.peel[i];
      moveDot(i + 1);
      $$('.tk-node')[i + 1].classList.add('on');
      await w(850);
      pulseNode(p.node);
      const s = addStage(box, String(n++), `${names[i]} (${p.node}) peels ${p.layer}`, p.digest_ok ? 'digest MATCH' : 'digest no match', true);
      s.tag.classList.add(p.digest_ok ? 'ok' : 'no');
      await scramble(s.pre, p.hex, 600 * f);
      s.foot.textContent = p.digest_ok
        ? `${names[i]} sees the plaintext cell: digest matches its Df, so it ${p.action}.`
        : `${names[i]} removes only ${p.layer}; the result is still ciphertext, digest check fails, so it ${p.action}.`;
      setRing(p.layer === 'K1' ? 'K1' : p.layer, 'peeled', true);
      await w(350);
    }
    moveDot(4);
    $$('.tk-node')[4].classList.add('on');
    await w(800);
    $('#core-t').textContent = 'OK';
    const rec = $('#recovered');
    rec.textContent = `Server received: "${res.recovered}"`;
    rec.hidden = false;
  }

  async function runPeel(res) {
    if (peel.busy) return;
    peel.busy = true;
    $('#btn-send').disabled = true; $('#btn-replay').disabled = true;
    $('#peel-err').hidden = true;
    try {
      if (!res) { res = await api('/api/peel', { message: $('#msg').value }); peel.last = res; }
      await playPeel(res);
    } catch (e) {
      const el = $('#peel-err'); el.textContent = `Error: ${e.message}`; el.hidden = false;
    } finally {
      peel.busy = false;
      $('#btn-send').disabled = false; $('#btn-replay').disabled = !peel.last;
    }
  }

  /* ================= PANEL 3 : correlation ================= */
  const charts = { ov: null, lat: null };
  function mkChart(id, xTitle) {
    if (!window.Chart) return null;
    const axis = (title, extra) => ({ title: { display: true, text: title, color: '#9fb3c8' }, ticks: { color: '#9fb3c8' }, grid: { color: '#16222e' }, ...extra });
    return new window.Chart($(id), {
      type: 'scatter',
      data: {
        datasets: [
          { label: 'Attacker Top-1 accuracy (%)', data: [], borderColor: '#ff4560', backgroundColor: '#ff4560', showLine: true, tension: 0.25, pointRadius: 5 },
          { label: 'Random baseline (1/N)', data: [], borderColor: '#8fa7be', borderDash: [6, 6], pointRadius: 0, showLine: true },
        ],
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: { duration: 350 },
        scales: { x: axis(xTitle, { min: 0 }), y: axis('Top-1 accuracy (%)', { min: 0, max: 100 }) },
        plugins: {
          legend: { labels: { color: '#cfe1f5' } },
          tooltip: { callbacks: { afterLabel: (c) => (c.raw && c.raw.m ? `pad ${c.raw.m.padding}% | delay ${c.raw.m.delay_ms} ms | N=${c.raw.m.clients} | ${c.raw.m.trials} trials | seed ${c.raw.m.seed}` : '') } },
        },
      },
    });
  }
  function updateCharts() {
    const n = parseInt($('#nclients').value, 10);
    const pts = state.corr.filter((p) => p.clients === n);
    const fb = $('#chart-fallback');
    if (!charts.ov) {
      fb.hidden = false;
      const tbl = H('table', {}, H('tr', {}, ...['pad %', 'delay ms', 'N', 'acc %', 'overhead %', 'latency ms'].map((t) => H('th', { text: t }))),
        ...pts.map((p) => H('tr', {}, ...[p.padding, p.delay_ms, p.clients, p.accuracy, p.overhead, p.latency_ms].map((v) => H('td', { text: String(v) })))));
      fb.replaceChildren(H('p', { text: 'Chart.js CDN unreachable (offline lab): showing the data table instead.' }), tbl);
      return;
    }
    fb.hidden = true;
    const fill = (ch, key) => {
      const d = pts.map((p) => ({ x: p[key], y: p.accuracy, m: p })).sort((a, b) => a.x - b.x);
      ch.data.datasets[0].data = d;
      const xs = d.map((p) => p.x), hi = Math.max(10, ...xs) * 1.05;
      ch.data.datasets[1].data = pts.length ? [{ x: 0, y: pts[pts.length - 1].baseline }, { x: hi, y: pts[pts.length - 1].baseline }] : [];
      ch.update();
    };
    fill(charts.ov, 'overhead'); fill(charts.lat, 'latency_ms');
  }
  function addCorr(p) {
    if (state.corrIds.has(p.id)) return;
    state.corrIds.add(p.id);
    state.corr.push(p);
    $('#k-acc').textContent = `${p.accuracy}%`;
    $('#k-base').textContent = `${p.baseline}%`;
    $('#k-ov').textContent = `${p.overhead}%`;
    $('#k-lat').textContent = `${p.latency_ms} ms`;
    updateCharts();
  }
  let corrBusy = false;
  async function runCorr(pad, dly, label) {
    const body = { padding: pad, delay_ms: dly, clients: parseInt($('#nclients').value, 10), trials: parseInt($('#trials').value, 10) };
    $('#corr-status').textContent = label || `running: padding ${pad}%, delay ${dly} ms ...`;
    const r = await api('/api/correlate', body);
    addCorr(r);
    return r;
  }
  async function guarded(fn) {
    if (corrBusy) return;
    corrBusy = true;
    $$('#p3 .btn').forEach((b) => { b.disabled = true; });
    try { await fn(); $('#corr-status').textContent = 'done'; } catch (e) { $('#corr-status').textContent = ''; toast(`Correlation failed: ${e.message}`); } finally {
      corrBusy = false; $$('#p3 .btn').forEach((b) => { b.disabled = false; });
    }
  }

  /* ================= PANEL 4 : alerts ================= */
  const BADGE = { tamper: ['DESTROY', 'b-red'], replay: ['REPLAY REJECTED', 'b-amber'], evil_exit: ['EVIL-EXIT', 'b-mag'], immune: ['IMMUNE', 'b-green'] };
  const mcount = { http: 0, https: 0, onion: 0 };
  const cnt = { all: 0, tamper: 0, replay: 0, evil: 0 };
  function setMatrix(proto, bad) {
    mcount[proto]++;
    const el = $(`#m-${proto}`);
    el.className = 'mcell ' + (bad ? 'bad' : 'good');
    $('b', el).textContent = bad ? 'COMPROMISED' : 'IMMUNE';
    $('small', el).textContent = `${mcount[proto]} events | ${bad ? 'plaintext tampered' : 'GCM tag rejected forgery'}`;
  }
  function renderAlert(a, live) {
    const [txt0, cls] = BADGE[a.kind];
    const txt = a.kind === 'evil_exit' && a.proto === 'http' ? 'HTTP INJECTED' : txt0;
    const li = H('li', {}, H('span', { class: 't', text: clock(a.ts) }),
      H('span', { class: 'badge ' + (a.kind === 'evil_exit' && a.proto === 'http' ? 'b-red' : cls), text: txt }),
      H('span', { class: 'n', text: a.node ? (state.meta[a.node] || {}).label || a.node : (a.proto || '').toUpperCase() }),
      H('span', { class: 'd', text: a.detail }));
    li.dataset.k = a.kind === 'evil_exit' || a.kind === 'immune' ? 'evil' : a.kind;
    li.hidden = state.filter !== 'all' && li.dataset.k !== state.filter;
    const feed = $('#feed');
    feed.prepend(li);
    while (feed.children.length > 150) feed.lastChild.remove();
    if (live) {
      cnt.all++; cnt[li.dataset.k]++;
      $('#st-alerts').textContent = String(cnt.all);
      for (const k of Object.keys(cnt)) $(`#c-${k}`).textContent = String(cnt[k]);
      if (a.kind === 'evil_exit' && a.proto === 'http') setMatrix('http', true);
      if (a.kind === 'immune' && (a.proto === 'https' || a.proto === 'onion')) setMatrix(a.proto, false);
    }
  }

  /* ================= SSE ================= */
  const handlers = {
    circuit(c) {
      if (c.state === 'closed') { state.circuits.delete(c.id); removeCircuitEl(c.id, false); } else { state.circuits.set(c.id, c); drawCircuit(c); }
      refreshNodes();
      if (state.selected) renderInspector();
    },
    cell(e) {
      state.cells++; $('#st-cells').textContent = String(state.cells);
      pulseNode(e.node);
      const g = $(`.circ[data-id="${CSS.escape(e.circ)}"]`, gPaths);
      if (g) $$(`.seg[data-to="${e.node}"]`, g).forEach((s) => { s.classList.add('flash'); setTimeout(() => s.classList.remove('flash'), 350); });
    },
    spy(e) {
      const l = state.spy.get(e.node) || [];
      l.push(e); if (l.length > 20) l.shift();
      state.spy.set(e.node, l);
      if (e.node === state.selected) renderSpy(false);
    },
    alert(a) { renderAlert(a, true); },
    corr(p) { addCorr(p); },
  };
  function onSnapshot(s) {
    state.circuits.clear(); gPaths.replaceChildren();
    s.circuits.forEach((c) => { state.circuits.set(c.id, c); drawCircuit(c); });
    refreshNodes();
    state.cells = s.cells; $('#st-cells').textContent = String(s.cells);
    for (const [n, l] of Object.entries(s.spy)) state.spy.set(n, l);
    $('#feed').replaceChildren();
    Object.keys(cnt).forEach((k) => { cnt[k] = 0; });
    Object.keys(mcount).forEach((k) => { mcount[k] = 0; });
    s.alerts.forEach((a) => renderAlert(a, true));
    state.corr = []; state.corrIds.clear();
    s.corr.forEach((p) => { state.corrIds.add(p.id); state.corr.push(p); });
    if (state.corr.length) { const p = state.corr[state.corr.length - 1]; $('#k-acc').textContent = `${p.accuracy}%`; $('#k-base').textContent = `${p.baseline}%`; $('#k-ov').textContent = `${p.overhead}%`; $('#k-lat').textContent = `${p.latency_ms} ms`; }
    updateCharts();
    if (state.selected) { renderInspector(); renderSpy(true); }
  }
  function connect() {
    const es = new EventSource('/events');
    es.onopen = () => setConn(true);
    es.onerror = () => setConn(false);
    es.addEventListener('snapshot', (e) => onSnapshot(JSON.parse(e.data)));
    for (const t of Object.keys(handlers)) es.addEventListener(t, (e) => handlers[t](JSON.parse(e.data)));
  }

  /* ================= wiring ================= */
  function wire() {
    $('#peel-form').addEventListener('submit', (e) => { e.preventDefault(); runPeel(null); });
    $('#btn-replay').addEventListener('click', () => runPeel(peel.last));

    const syncOut = () => { $('#o-pad').textContent = `${$('#pad').value}%`; $('#o-dly').textContent = `${$('#dly').value} ms`; };
    $('#pad').addEventListener('input', syncOut); $('#dly').addEventListener('input', syncOut); syncOut();
    $('#nclients').addEventListener('change', updateCharts);
    $('#btn-run').addEventListener('click', () => guarded(() => runCorr(+$('#pad').value, +$('#dly').value)));
    $('#btn-sweep-pad').addEventListener('click', () => guarded(async () => {
      const lv = [0, 20, 40, 60, 80, 100];
      for (let i = 0; i < lv.length; i++) await runCorr(lv[i], +$('#dly').value, `padding sweep ${i + 1}/${lv.length} (${lv[i]}%)`);
    }));
    $('#btn-sweep-dly').addEventListener('click', () => guarded(async () => {
      const lv = [0, 60, 120, 180, 240, 300];
      for (let i = 0; i < lv.length; i++) await runCorr(+$('#pad').value, lv[i], `delay sweep ${i + 1}/${lv.length} (${lv[i]} ms)`);
    }));
    $('#btn-clear').addEventListener('click', () => {
      state.corr = []; state.corrIds.clear();
      ['#k-acc', '#k-base', '#k-ov', '#k-lat'].forEach((s) => { $(s).textContent = '–'; });
      updateCharts();
    });

    $$('[data-atk]').forEach((b) => b.addEventListener('click', async () => {
      try { await api('/api/attack', { kind: b.dataset.atk, proto: b.dataset.proto }); } catch (e) { toast(`Attack demo failed: ${e.message}`); }
    }));
    $$('#filters .chip').forEach((c) => c.addEventListener('click', () => {
      state.filter = c.dataset.f;
      $$('#filters .chip').forEach((x) => x.classList.toggle('on', x === c));
      $$('#feed li').forEach((li) => { li.hidden = state.filter !== 'all' && li.dataset.k !== state.filter; });
    }));
    $('#spy-freeze').addEventListener('change', () => renderSpy(false));
  }

  async function init() {
    try {
      const t = await api('/api/topology');
      state.meta = t.nodes; state.knowledge = t.knowledge;
    } catch (e) { toast(`Cannot load topology: ${e.message}`); return; }
    buildTopo();
    charts.ov = mkChart('#ch-ov', 'Bandwidth overhead (%)');
    charts.lat = mkChart('#ch-lat', 'Added latency (ms)');
    wire();
    updateCharts();
    connect();
  }
  document.addEventListener('DOMContentLoaded', init);
})();

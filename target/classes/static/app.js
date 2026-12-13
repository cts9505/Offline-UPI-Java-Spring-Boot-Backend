'use strict';
const $ = s => document.querySelector(s);
const NAMES = {SETTLED:'200 Success', WRONG_PIN:'401 Wrong PIN', BAD_SIGNATURE:'401 Bad signature',
  UNKNOWN_DEVICE:'401 Unknown device', DECLINED:'403 Declined', WRONG_SENDER:'403 Wrong sender',
  UNKNOWN_RECEIVER:'404 Receiver not found', DUPLICATE_NONCE:'409 Duplicate', STALE:'410 Expired',
  INSUFFICIENT_FUNDS:'422 Insufficient funds', LOCKED:'423 Account locked'};
const name = r => NAMES[r] || '400 ' + r;
const label = t => name(t.reason || t.outcome);
const time = t => new Date(t).toLocaleTimeString();
let token = '', transactions = [], logs = [], paused = false, streaming = false;
const shown = {};

async function api(path, method = 'GET', body) {
  const res = await fetch(path, {method, headers: {'X-Admin-Token': token},
    body: body ? JSON.stringify(body) : undefined});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.message || 'Request failed'), {status: res.status});
  return data;
}

// Cells are set with textContent or nodes, so server data is never parsed as HTML.
function rows(section, items, cells) {
  $(`#${section} tbody`).replaceChildren(...items.map(item => {
    const tr = document.createElement('tr');
    for (const value of cells(item)) {
      const td = document.createElement('td');
      td.append(...[value].flat().map(v => v instanceof Node ? v : document.createTextNode(v ?? '')));
      tr.append(td);
    }
    return tr;
  }));
}

function button(text, action, style = '') {
  const b = document.createElement('button');
  b.type = 'button'; b.textContent = text; b.className = style;
  b.onclick = async () => {
    b.disabled = true;
    try { await action(); } catch (e) { alert(e.message); }
    for (const k in shown) delete shown[k];
    refresh();
  };
  return b;
}

// Redraw only when data changed, so buttons do not move under the pointer.
function changed(key, data) {
  const text = JSON.stringify(data);
  if (shown[key] === text) return false;
  shown[key] = text;
  return true;
}

function drawTransactions() {
  const q = $('#search').value.toLowerCase(), o = $('#outcome').value;
  const list = transactions.filter(t => (!o || t.outcome === o) &&
    [t.sender, t.receiver, t.packetId, label(t)].join(' ').toLowerCase().includes(q));
  rows('transactions', list, t => [time(t.at), t.sender, t.receiver, t.amount, label(t), t.bridge, t.hops,
    button('Inspect', () => inspect(t.packetHash, t), 'secondary')]);
}

function table(title, data) {
  const t = document.createElement('table');
  t.append(...Object.entries(data).map(([k, v]) => {
    const tr = document.createElement('tr');
    tr.append(el('th', k), el('td', String(v)));
    return tr;
  }));
  return [el('h2', title), t];
}

async function inspect(hash, txn) {
  let p;
  try { p = await api('/api/packets/' + hash); }
  catch (e) {
    // After a restart only the stored transaction and receipt remain.
    if (e.status !== 404) throw e;
    p = {packetHash: hash, receipt: await api('/api/receipts/' + hash).catch(() => null)};
  }
  const {decrypted, receipt, wrappedKey, iv, encryptedData, authTag, ...route} = p;
  const parts = [...table('Route', route)];
  if (txn) parts.push(...table('Transaction', txn));
  if (wrappedKey) parts.push(...table('Encrypted packet', {wrappedKey, iv, encryptedData, authTag}));
  if (decrypted) parts.push(...table('Decrypted by server', decrypted));
  if (receipt) parts.push(...table('Signed receipt', receipt));
  $('#info').replaceChildren(...parts);
  $('#inspector').showModal();
}

function drawLogs() {
  if (paused) return;
  const q = $('#logSearch').value.toLowerCase(), level = $('#level').value, cat = $('#category').value;
  const list = logs.filter(e => (!level || e.level === level) && (!cat || e.category === cat) &&
    e.message.toLowerCase().includes(q)).slice(-200).reverse();
  rows('logs', list, e => [time(e.at), e.level, e.category, e.message]);
}

const STEPS = [['Packet ID matches ciphertext'], ['Decrypted by server', 'DECRYPT_FAILED', 'BAD_PAYLOAD'],
  ['Device signature', 'UNKNOWN_DEVICE', 'BAD_SIGNATURE'], ['Not a replay', 'DUPLICATE_NONCE'], ['Sender owns account', 'WRONG_SENDER'],
  ['Within 24 hours', 'STALE', 'FUTURE_DATED'], ['Demo PIN', 'WRONG_PIN', 'LOCKED'], ['Receiver exists', 'UNKNOWN_RECEIVER'],
  ['Amount and balance', 'BAD_AMOUNT', 'INSUFFICIENT_FUNDS']];
let selected = '';

function el(tag, text, cls = '') {
  const e = document.createElement(tag);
  e.textContent = text; e.className = cls;
  return e;
}

// The server checks in this order, so everything before the failing step has passed.
function detail(p) {
  $('#detail').classList.toggle('hidden', !p);
  if (!p) return;
  const path = el('p', `Sender (offline)  >  BLE mesh, ${p.hops} hop(s)  >  Bridge ${p.bridge}  >  Server  >  Waiting for reply`);
  const fail = STEPS.findIndex(s => s.includes(p.check));
  const list = el('ol', '', 'steps');
  list.append(...STEPS.map((s, i) => fail < 0 || i < fail ? el('li', s[0] + ': passed', 'ok')
    : i === fail ? el('li', s[0] + ': failed', 'bad') : el('li', s[0] + ': not checked', 'skip')));
  $('#detail').replaceChildren(el('h2', `${p.senderVpa} to ${p.receiverVpa}, Rs ${p.amount}`), path, list);
}

function cards(id, items) {
  $(id).replaceChildren(...items.map(([title, value]) => {
    const c = el('div', '', 'card');
    c.append(el('span', title), el('strong', value));
    return c;
  }));
}

async function refresh() {
  if (!token) return;
  try {
    const [health, queue, txns, accounts, packets] = await Promise.all(['/api/health', '/api/review',
      '/api/transactions', '/api/admin/accounts', '/api/packets'].map(p => api(p)));
    $('#state').textContent = 'Connected';
    $('#offline').classList.add('hidden');
    $('#app').classList.remove('hidden');
    $('#mode').classList.remove('hidden');
    $('#login').classList.add('hidden');
    $(`[name=mode][value="${health.reviewMode}"]`).checked = true;
    $('#encKey').textContent = health.encryptionKeyFingerprint;
    $('#recKey').textContent = health.receiptKeyFingerprint;
    $('#count').textContent = queue.length ? `(${queue.length})` : '';
    const ok = txns.filter(t => t.outcome === 'SETTLED');
    cards('#stats', [['Waiting', queue.length], ['Settled', ok.length], ['Rejected', txns.length - ok.length],
      ['Amount settled', 'Rs ' + ok.reduce((n, t) => n + Number(t.amount), 0).toFixed(2)]]);
    cards('#balances', accounts.map(a => [`${a.name}, ${a.bank}`, 'Rs ' + a.balance]));
    detail(queue.find(p => p.packetHash === selected) || queue[0]);
    if (changed('queue', queue)) rows('queue', queue, p => [time(p.receivedAt), p.senderVpa, p.receiverVpa,
      p.amount, p.bridge, p.hops, [
        button('Send ' + name(p.check), () => api(`/api/review/${p.packetHash}/send`, 'POST')),
        button('Decline', () => api(`/api/review/${p.packetHash}/decline`, 'POST'), 'secondary'),
        button('Checks', async () => { selected = p.packetHash; }, 'secondary'),
        button('Inspect', () => inspect(p.packetHash), 'secondary')]]);
    if (changed('txns', txns)) { transactions = txns; drawTransactions(); }
    if (changed('accounts', accounts)) rows('devices', accounts, a => {
      const actions = [];
      if (a.locked) actions.push(button('Unlock',
        () => api(`/api/admin/accounts/${a.vpa}/unlock`, 'POST')));
      if (a.registered) actions.push(button('Unlink phone', async () => {
        if (confirm(`Unlink the phone from ${a.vpa}?`)) await api('/api/devices/' + a.deviceId, 'DELETE');
      }, 'secondary'));
      actions.push(button('Remove user', async () => {
        if (confirm(`Remove ${a.name} (${a.vpa})? Past transactions are kept.`))
          await api('/api/admin/users/' + a.vpa, 'DELETE');
      }, 'secondary'));
      return [a.name, a.vpa, a.bank, a.accountNumber, a.ifsc, a.balance, a.locked ? 'Locked' : a.registered ? 'Registered' : 'Not registered',
        a.enrolmentCode || '', actions];
    });
    if (changed('packets', packets)) rows('packets', packets, p => [time(p.lastAt), p.packetHash.slice(0, 12),
      p.bridge, p.hops, p.uploads, p.status === 'PENDING' ? '202 Pending' : name(p.status),
      button('Inspect', () => inspect(p.packetHash), 'secondary')]);
    if (!streaming) stream();
  } catch (e) {
    if (e.status === 403) {
      token = '';
      $('#state').textContent = 'Wrong admin token';
      $('#login').classList.remove('hidden');
    } else {
      $('#state').textContent = 'Disconnected';
      $('#offline').classList.remove('hidden');
    }
  }
}

// EventSource cannot send headers, so the stream is read with fetch to keep the token out of the URL.
async function stream() {
  streaming = true;
  try {
    const res = await fetch('/api/stream', {headers: {'X-Admin-Token': token}});
    if (!res.ok) return;
    logs = await api('/api/logs');
    drawLogs();
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = '';
    for (;;) {
      const {value, done} = await reader.read();
      if (done) break;
      buffer += value;
      const parts = buffer.split('\n\n');
      buffer = parts.pop();
      for (const part of parts) {
        if (part.startsWith('data:')) logs.push(JSON.parse(part.slice(5)));
      }
      logs = logs.slice(-500);
      drawLogs();
    }
  } catch (e) {
    // The next refresh reconnects.
  } finally {
    streaming = false;
  }
}

$('#login').onsubmit = e => { e.preventDefault(); token = $('#token').value; refresh(); };
$('#mode').onchange = async e => {
  try { await api('/api/review/mode', 'POST', {enabled: e.target.value === 'true'}); }
  catch (err) { alert(err.message); }
  refresh();
};
for (const tab of document.querySelectorAll('nav button')) {
  tab.onclick = () => {
    document.querySelectorAll('nav button').forEach(b => b.classList.toggle('on', b === tab));
    document.querySelectorAll('section').forEach(s => s.classList.toggle('hidden', s.id !== tab.dataset.tab));
  };
}
$('#addUser').onsubmit = async e => {
  e.preventDefault();
  try {
    await api('/api/admin/users', 'POST', Object.fromEntries(new FormData(e.target)));
    e.target.reset();
    refresh();
  } catch (err) { alert(err.message); }
};
$('#present').onclick = () => document.body.classList.toggle('present');
$('#runLab').onclick = async () => {
  $('#runLab').disabled = true;
  try {
    rows('lab', await api('/api/lab', 'POST'), r => [r.scenario, r.expected, r.actual,
      el('span', r.passed ? 'Behaved as expected' : 'Unexpected', r.passed ? 'ok' : 'bad')]);
  } catch (e) { alert(e.message); }
  $('#runLab').disabled = false;
};
$('#search').oninput = $('#outcome').onchange = drawTransactions;
$('#logSearch').oninput = $('#level').onchange = $('#category').onchange = drawLogs;
$('#pause').onclick = () => {
  paused = !paused;
  $('#pause').textContent = paused ? 'Resume' : 'Pause';
  drawLogs();
};
addEventListener('offline', () => $('#offline').classList.remove('hidden'));
addEventListener('online', refresh);
setInterval(refresh, 2000);

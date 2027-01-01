// The UI is a client of /api/v1 and nothing else. Every value from the server is put
// on the page as text, never as markup.
'use strict';

const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem('simp-token');
let status = {};
let tab = 'Agents';
let timer = null;

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, '');
    else if (value !== false && value != null) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child != null) node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

async function api(method, path, body) {
  const response = await fetch('/api/v1/' + path, {
    method,
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) {
    signOut('That token was not accepted.');
    throw new Error('not signed in');
  }
  if (!response.ok) throw new Error(data.error || 'HTTP ' + response.status);
  return data;
}

function signOut(why) {
  sessionStorage.removeItem('simp-token');
  token = null;
  clearInterval(timer);
  $('app').hidden = true;
  $('signout').hidden = true;
  $('login').hidden = false;
  $('login-error').textContent = why || '';
}

async function start() {
  if (!token) return signOut();
  try {
    status = await api('GET', 'status');
  } catch (e) {
    return;
  }
  $('login').hidden = true;
  $('app').hidden = false;
  $('signout').hidden = false;
  $('status').replaceChildren(
    'proxy ', el('code', {}, status.proxy), ' · ',
    el('a', { href: status.ca, download: 'simp-ca.pem' }, 'CA certificate'),
    ' · ', status.version);
  show(tab);
}

const views = { Agents: agents, Secrets: secrets, Rules: rules, Activity: activity, Audit: audit };

async function show(name) {
  tab = name;
  clearInterval(timer);
  $('message').textContent = '';
  $('tabs').replaceChildren(...Object.keys(views).map((v) =>
    el('button', { class: v === tab ? 'on' : '', onclick: () => show(v) }, v)));
  await redraw();
  if (name === 'Activity') timer = setInterval(redraw, 2000);
}

async function redraw() {
  try {
    $('view').replaceChildren(...await views[tab]());
  } catch (e) {
    $('message').textContent = e.message;
  }
}

// Runs a change, then redraws. Errors from the server are shown as they are.
async function act(change) {
  $('message').textContent = '';
  try {
    await change();
    await redraw();
  } catch (e) {
    $('message').textContent = e.message;
  }
}

function table(head, rows) {
  if (!rows.length) return el('p', { class: 'muted' }, 'None yet.');
  return el('table', {},
    el('thead', {}, el('tr', {}, head.map((h) => el('th', {}, h)))),
    el('tbody', {}, rows));
}

function field(label, props) {
  return el('label', {}, label, el('input', props));
}

function list(text) {
  return text.split(',').map((s) => s.trim()).filter(Boolean);
}

// Shows a new agent token, once, with what is needed to use it.
function showCredentials(c) {
  const url = c.proxy.replace('http://', `http://${c.name}:${c.token}@`);
  $('once').hidden = false;
  $('once').replaceChildren(
    el('strong', {}, `Token for ${c.name}. It is shown this once and not stored.`),
    el('pre', {}, c.token),
    'Try it (after saving the CA certificate as simp-ca.pem):',
    el('pre', {}, `curl --proxy '${url}' --cacert simp-ca.pem https://example.com/`),
    'Or for a program:',
    el('pre', {}, `HTTPS_PROXY='${url}' SSL_CERT_FILE=simp-ca.pem <program>`),
    el('button', { onclick: () => { $('once').hidden = true; $('once').replaceChildren(); } }, 'Done'));
}

async function agents() {
  const [all, known] = await Promise.all([api('GET', 'agents'), api('GET', 'secrets')]);
  const names = known.map((s) => s.name);
  const rows = all.map((a) => el('tr', {},
    el('td', { class: 'mono' }, a.name),
    el('td', {}, el('input', {
      type: 'checkbox', checked: a.all_access,
      onchange: (e) => act(() => api('PUT', 'agents/' + a.name, { all_access: e.target.checked })),
    })),
    el('td', {}, el('div', { class: 'checks' }, names.map((n) => el('label', {},
      el('input', {
        type: 'checkbox', checked: a.secrets.includes(n),
        onchange: (e) => act(() => api('PUT', 'agents/' + a.name, {
          secrets: e.target.checked ? [...a.secrets, n] : a.secrets.filter((s) => s !== n),
        })),
      }), n)), names.length ? null : el('span', { class: 'muted' }, 'no secrets defined'))),
    el('td', { class: 'actions' },
      el('button', {
        onclick: () => confirm(`Replace the token of ${a.name}? The old one stops working.`) &&
          act(async () => showCredentials(await api('POST', `agents/${a.name}/token`))),
      }, 'New token'), ' ',
      el('button', {
        class: 'danger',
        onclick: () => confirm(`Delete agent ${a.name}?`) && act(() => api('DELETE', 'agents/' + a.name)),
      }, 'Delete'))));

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      act(async () => showCredentials(await api('POST', 'agents', {
        name: data.get('name'),
        all_access: data.get('all_access') === 'on',
        secrets: data.getAll('secret'),
      })));
    },
  },
    el('h3', {}, 'New agent'),
    field('Name', { name: 'name', required: true, pattern: '[A-Za-z0-9._-]{1,64}' }),
    el('label', { class: 'check' }, el('input', { type: 'checkbox', name: 'all_access' }),
      'All access (any public address)'),
    el('div', { class: 'wide checks' }, names.map((n) => el('label', {},
      el('input', { type: 'checkbox', name: 'secret', value: n }), n))),
    el('div', {}, el('button', {}, 'Create agent')));

  return [table(['Agent', 'All access', 'Secrets', ''], rows), form];
}

function describe(b) {
  const where = `${b.host}:${b.port}${b.path || ''}`;
  const how = `${b.header}: ${b.format.replace('{secret}', '•••')}`;
  return `${b.methods ? b.methods.join(',') + ' ' : ''}${where} → ${how}`;
}

async function secrets() {
  const all = await api('GET', 'secrets');
  const rows = all.map((s) => el('tr', {},
    el('td', { class: 'mono' }, s.name),
    el('td', { class: 'mono' }, s.bindings.map((b) => el('div', {}, describe(b)))),
    el('td', {}, s.agents.join(', ') || el('span', { class: 'muted' }, 'nobody')),
    el('td', { class: 'actions' },
      el('button', {
        onclick: () => {
          const value = prompt(`New value for ${s.name}. The current value cannot be shown.`);
          if (value) act(() => api('PUT', 'secrets/' + s.name, { value }));
        },
      }, 'Replace value'), ' ',
      el('button', {
        class: 'danger',
        onclick: () => confirm(`Delete secret ${s.name}? Agents lose it.`) &&
          act(() => api('DELETE', 'secrets/' + s.name)),
      }, 'Delete'))));

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      const binding = {
        host: data.get('host'),
        port: Number(data.get('port')) || 443,
        header: data.get('header'),
        format: data.get('format') || '{secret}',
      };
      if (data.get('path')) binding.path = data.get('path');
      if (data.get('methods')) binding.methods = list(data.get('methods'));
      act(async () => {
        await api('PUT', 'secrets/' + data.get('name'), { value: data.get('value'), bindings: [binding] });
        e.target.reset();
      });
    },
  },
    el('h3', {}, 'New secret'),
    field('Name', { name: 'name', required: true, pattern: '[A-Za-z0-9._-]{1,64}' }),
    field('Value (never shown again)', { name: 'value', type: 'password', required: true, autocomplete: 'off' }),
    field('Host (api.example.com or *.example.com)', { name: 'host', required: true }),
    field('Port', { name: 'port', type: 'number', value: '443', min: '1', max: '65535' }),
    field('Path prefix (optional)', { name: 'path', placeholder: '/v1' }),
    field('Methods (optional)', { name: 'methods', placeholder: 'GET, POST' }),
    field('Header', { name: 'header', required: true, value: 'Authorization' }),
    field('Format', { name: 'format', value: 'Bearer {secret}' }),
    el('div', {}, el('button', {}, 'Save secret')));

  return [table(['Secret', 'Injected into', 'Granted to', ''], rows), form];
}

async function rules() {
  const all = await api('GET', 'rules');
  const rows = all.map((r) => el('tr', {},
    el('td', {}, r.id),
    el('td', { class: r.action }, r.action),
    el('td', { class: 'mono' }, r.host || r.cidr),
    el('td', {}, r.ports ? r.ports.join(', ') : 'any'),
    el('td', {}, r.agents ? r.agents.join(', ') : 'every agent'),
    el('td', { class: 'actions' }, el('button', {
      class: 'danger', onclick: () => act(() => api('DELETE', 'rules/' + r.id)),
    }, 'Delete'))));

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      const target = data.get('target').trim();
      const isCidr = /^[0-9a-fA-F:.]+(\/\d+)?$/.test(target) && (target.includes('/') || target.includes(':'));
      const rule = { action: data.get('action'), [isCidr ? 'cidr' : 'host']: target };
      if (data.get('ports')) rule.ports = list(data.get('ports')).map(Number);
      if (data.get('agents')) rule.agents = list(data.get('agents'));
      act(async () => { await api('POST', 'rules', rule); e.target.reset(); });
    },
  },
    el('h3', {}, 'New rule'),
    el('label', {}, 'Action', el('select', { name: 'action' },
      el('option', {}, 'allow'), el('option', {}, 'deny'))),
    field('Host, *.domain or address range', { name: 'target', required: true, placeholder: '10.0.0.0/8' }),
    field('Ports (optional)', { name: 'ports', placeholder: '443, 8443' }),
    field('Agents (optional)', { name: 'agents', placeholder: 'every agent' }),
    el('div', {}, el('button', {}, 'Add rule')),
    el('p', { class: 'wide muted' },
      'A deny rule beats everything. An allow rule passes the connection through untouched, ' +
      'and is how a private address is opened.'));

  return [table(['Id', 'Action', 'Target', 'Ports', 'Agents', ''], rows), form];
}

function time(t) {
  return new Date(t).toLocaleTimeString();
}

async function activity() {
  const all = await api('GET', 'activity?limit=200');
  return [
    el('p', { class: 'muted' }, 'What the proxy has just done, newest first. Kept in memory only.'),
    table(['Time', 'Agent', 'Destination', 'Decision', 'Detail'], all.map((e) => el('tr', {},
      el('td', {}, time(e.time)),
      el('td', { class: 'mono' }, e.agent),
      el('td', { class: 'mono' }, `${e.host}:${e.port}`),
      el('td', { class: e.decision }, e.decision),
      el('td', { class: 'mono' }, e.detail)))),
  ];
}

async function audit() {
  const all = await api('GET', 'audit?limit=200');
  return [table(['Time', 'Who', 'Action', 'Target', 'Detail'], all.map((a) => el('tr', {},
    el('td', {}, new Date(a.time).toLocaleString()),
    el('td', {}, a.actor),
    el('td', {}, a.action),
    el('td', { class: 'mono' }, a.target),
    el('td', { class: 'mono' }, a.detail))))];
}

$('login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  token = $('login-token').value.trim();
  $('login-token').value = '';
  sessionStorage.setItem('simp-token', token);
  start();
});
$('signout').addEventListener('click', () => signOut());
start();

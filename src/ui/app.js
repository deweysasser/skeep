// The UI is a client of /api/v1 and nothing else. Every value from the server is put
// on the page as text, never as markup.
'use strict';

const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem('skeep-token');
// `skeep ui` prints a link that carries the token after the '#'. Take it from there and
// clear the address, so that it is not left in the address bar or the history.
if (location.hash.startsWith('#token=')) {
  token = location.hash.slice('#token='.length);
  sessionStorage.setItem('skeep-token', token);
  history.replaceState(null, '', location.pathname);
}
// Set when a person signed in with OIDC: the browser holds a session cookie this
// script cannot read, and changes must carry the session's CSRF token.
let session = null;
let status = {};
// Who is signed in: { user, admin, rules }. A token is an administrator.
let me = {};
// The users, by id, when the caller is an administrator; for showing owners.
let people = [];
let tab = 'Agents';
// The agent whose own screen is open, if any.
let selected = null;
let timer = null;
// The rule open for editing on the Rules tab.
let editing = null;
// What a form is to start with, when a line of the Activity tab sent the person
// here: { rule } on the Rules tab, { binding } on the Secrets tab. Nothing is made
// until they have read the form and sent it.
let drafted = null;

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
  const headers = { 'content-type': 'application/json' };
  if (token) headers.authorization = 'Bearer ' + token;
  else if (session) headers['x-csrf-token'] = session.csrf;
  const response = await fetch('/api/v1/' + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) {
    forget(token ? 'That token was not accepted.' : 'Your sign-in has ended.');
    throw new Error('not signed in');
  }
  if (!response.ok) throw new Error(data.error || 'HTTP ' + response.status);
  return data;
}

// Drops what this page knows and shows the sign-in page.
async function forget(why) {
  sessionStorage.removeItem('skeep-token');
  token = null;
  session = null;
  clearInterval(timer);
  $('app').hidden = true;
  $('signout').hidden = true;
  $('who').textContent = '';
  $('status').textContent = '';
  $('login').hidden = false;
  $('login-error').textContent = why || '';
  // With OIDC set up, that is the way in; the token is the fallback.
  const info = await fetch('/auth/info').then((r) => r.json()).catch(() => ({}));
  $('login-oidc').hidden = !info.oidc;
  $('login-token-box').open = !info.oidc;
  if (info.oidc) {
    let host = info.issuer;
    try { host = new URL(info.issuer).host; } catch (e) { /* shown as given */ }
    $('login-link').textContent = 'Sign in with ' + host;
    $('login-issuer').textContent = 'You will be sent to ' + info.issuer + ' and back.';
  }
}

async function signOut() {
  if (session) {
    await fetch('/auth/logout', { method: 'POST', headers: { 'x-csrf-token': session.csrf } })
      .catch(() => {});
  }
  forget();
}

async function start() {
  if (!token) {
    // No token: perhaps the browser holds a session from signing in.
    const response = await fetch('/api/v1/session').catch(() => null);
    if (!response || !response.ok) {
      // Signing in comes back to the first page. Where they were headed is kept.
      if (location.pathname !== '/') sessionStorage.setItem('skeep-return', location.pathname);
      return forget();
    }
    session = await response.json();
  }
  try {
    status = await api('GET', 'status');
    me = await api('GET', 'session');
  } catch (e) {
    return;
  }
  $('login').hidden = true;
  $('app').hidden = false;
  $('signout').hidden = false;
  $('signout').textContent = session ? 'Sign out' : 'Forget token';
  $('who').textContent = (me.user ? me.user.name || me.user.label : 'API token') + (me.admin ? ' · administrator' : '');
  $('status').replaceChildren(
    'proxy ', el('code', { id: 'proxy-url' }, reachable(status.proxy)), ' · ',
    el('a', { href: status.ca, download: 'skeep-ca.pem' }, 'CA certificate'),
    ' · ', status.version);
  const headed = sessionStorage.getItem('skeep-return');
  sessionStorage.removeItem('skeep-return');
  route(location.pathname === '/' && headed ? headed : location.pathname);
  arriving = true;
  await enter();
  arriving = false;
}

const views = {
  Agents: agents, Secrets: secrets, Rules: rules, Activity: activity, Users: users, Audit: audit, Settings: settings,
};
const adminOnly = ['Users', 'Audit', 'Settings'];

// Every screen has an address: /agents, /agents/NAME, /secrets/NAME, /rules/ID and
// so on. The address is worked out from what is shown, and what is shown from the
// address, so a link to a screen opens that screen.
function address() {
  const base = '/' + tab.toLowerCase();
  if (selected && (tab === 'Agents' || tab === 'Secrets')) return base + '/' + encodeURIComponent(selected);
  if (editing && tab === 'Rules') return base + '/' + editing.id;
  return base;
}

// Sets what is shown from an address. One that names nothing known is the first tab.
function route(path) {
  const [first, second] = path.split('/').filter(Boolean);
  const name = Object.keys(views).find((v) => v.toLowerCase() === first);
  tab = name && (me.admin || !adminOnly.includes(name)) ? name : 'Agents';
  selected = null;
  editing = null;
  drafted = null;
  let item = null;
  try {
    item = second ? decodeURIComponent(second) : null;
  } catch (e) {
    item = null;
  }
  if (item && (tab === 'Agents' || tab === 'Secrets')) selected = item;
  if (item && tab === 'Rules' && /^\d+$/.test(item)) editing = { id: Number(item) };
}

// Puts the address of what is shown in the address bar. Going somewhere adds to the
// history; being sent on from an address that named nothing does not.
let arriving = false;
function sync() {
  const now = address();
  if (location.pathname === now) return;
  if (arriving || location.pathname === '/') history.replaceState(null, '', now);
  else history.pushState(null, '', now);
}

// A link to a screen: a real address, so that it can be copied or opened in another
// tab, which goes there without loading the page again when it is simply clicked.
function link(href, props, go, ...children) {
  return el('a', {
    ...props,
    href,
    onclick: (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button) return;
      e.preventDefault();
      go();
    },
  }, ...children);
}

// Counts the screens asked for and the draws begun, so that an answer that comes
// back after a later one was asked for is dropped, and not drawn over it.
let entered = 0;
let drawn = 0;

// Draws the tabs and the screen for what is shown now.
async function enter() {
  const mine = ++entered;
  clearInterval(timer);
  $('message').textContent = '';
  $('tabs').replaceChildren(...Object.keys(views)
    .filter((v) => me.admin || !adminOnly.includes(v))
    .map((v) => link('/' + v.toLowerCase(), { class: v === tab ? 'on' : '' }, () => show(v), v)));
  await redraw();
  // Someone went elsewhere meanwhile: the timer is theirs to set.
  if (mine !== entered) return;
  clearInterval(timer);
  const marked = document.querySelector('#view tr.marked');
  if (marked) marked.scrollIntoView({ block: 'center' });
  // The list is kept fresh, but not under someone who is marking text in it.
  if (tab === 'Activity') {
    timer = setInterval(() => { if (getSelection().isCollapsed) redraw(); }, 2000);
  }
}

window.addEventListener('popstate', async () => {
  if ($('app').hidden) return;
  route(location.pathname);
  arriving = true;
  await enter();
  arriving = false;
});

// The proxy's address as someone can use it. Where no address has been set and the
// proxy listens on every address, that is the name this page was reached by.
function reachable(url) {
  return url.replace(/\/\/(0\.0\.0\.0|\[::\])(?=:)/, '//' + location.hostname);
}

// What a user is called where something is given to them or decided about them.
// The name is whatever they chose at the provider, and two people can choose the
// same one, so it never stands without the address or id that is theirs alone.
function called(u) {
  return u.name ? `${u.name} (${u.label})` : u.label;
}

// Whose something is, in words.
function ownerName(owner) {
  if (owner == null) return 'system';
  if (me.user && me.user.id === owner) return 'you';
  const person = people.find((u) => u.id === owner);
  return person ? called(person) : owner;
}

// A choice of owner: the system or an admitted user. `onchange` gets the id, or null.
function ownerSelect(owner, onchange) {
  const option = (value, label) => el('option', { value, selected: value === (owner || '') }, label);
  return el('select', { onchange: (e) => onchange(e.target.value || null) },
    option('', 'system'),
    people.filter((u) => u.admitted || u.id === owner).map((u) => option(u.id, called(u))));
}

// Shows a tab. `rule` is a rule to open for editing on the Rules tab, and `draft`
// what its form for something new starts with.
async function show(name, rule, draft) {
  tab = name;
  selected = null;
  editing = rule || null;
  drafted = draft || null;
  await enter();
  if (drafted) {
    const form = document.querySelector('#view form.add');
    if (form) form.scrollIntoView({ block: 'nearest' });
  }
}

async function redraw() {
  try {
    if (me.admin) people = await api('GET', 'users');
    const mine = ++drawn;
    const screen = await views[tab]();
    if (mine !== drawn) return;
    // Whoever is typing in a table's filter goes on typing in it. Where they are in
    // it is read now, after the wait, so that what they typed meanwhile is counted.
    const at = document.activeElement;
    const typing = at && at.dataset && at.dataset.filter
      ? { key: at.dataset.filter, start: at.selectionStart, end: at.selectionEnd } : null;
    $('view').replaceChildren(...screen);
    sync();
    if (typing) {
      const again = [...document.querySelectorAll('#view input[data-filter]')]
        .find((i) => i.dataset.filter === typing.key);
      if (again) {
        again.focus();
        again.setSelectionRange(typing.start, typing.end);
      }
    }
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

// How each table is sorted and filtered, kept while the page is open so that a
// redraw, or the activity list refreshing, does not undo it.
const tables = {};

// A table whose columns sort when their heading is clicked, with a box that keeps
// only the rows holding what is typed. A cell sorts by its `data-sort` if it has
// one, else by its text. Sorting and filtering work on what is already on the
// page and ask the server nothing.
function table(head, rows) {
  if (!rows.length) return el('p', { class: 'muted' }, 'None yet.');
  const key = `${tab}/${selected || ''}/${head.join('|')}`;
  const state = tables[key] || (tables[key] = { by: null, down: false, filter: '' });
  const body = el('tbody', {});
  const count = el('span', { class: 'muted' });
  const value = (row, i) => {
    const cell = row.cells[i];
    return cell ? (cell.dataset.sort || cell.textContent) : '';
  };
  // What a row says, without its buttons: "Delete" is on every row.
  const says = (row) => [...row.cells].filter((c) => !c.classList.contains('actions'))
    .map((c) => c.textContent).join(' ').toLowerCase();
  const heads = head.map((h, i) => {
    if (!h) return el('th', {});
    return el('th', { class: 'sorts', title: 'Sort by this column', onclick: () => {
      // First click sorts up, the second down, the third puts the order back.
      if (state.by !== i) Object.assign(state, { by: i, down: false });
      else if (!state.down) state.down = true;
      else state.by = null;
      draw();
    } }, h, el('span', { class: 'arrow' }));
  });
  function draw() {
    const wanted = state.filter.trim().toLowerCase();
    // The row someone was sent to is shown whatever the filter says.
    let shown = rows.filter((r) => !wanted || r.classList.contains('marked') || says(r).includes(wanted));
    if (state.by != null) {
      const sign = state.down ? -1 : 1;
      shown = [...shown].sort((a, b) => sign * value(a, state.by)
        .localeCompare(value(b, state.by), undefined, { numeric: true, sensitivity: 'base' }));
    }
    body.replaceChildren(...shown);
    heads.forEach((th, i) => {
      const arrow = th.querySelector('.arrow');
      if (arrow) arrow.textContent = state.by === i ? (state.down ? ' ▼' : ' ▲') : '';
    });
    count.textContent = wanted ? `${shown.length} of ${rows.length}` : '';
  }
  // A short table inside one agent's or secret's screen does without the box.
  const box = !selected || rows.length > 5 || state.filter
    ? el('div', { class: 'filter' },
      el('input', {
        type: 'search', placeholder: 'Filter', 'aria-label': 'Filter this table', autocomplete: 'off',
        'data-filter': key, value: state.filter,
        oninput: (e) => { state.filter = e.target.value; draw(); },
      }), count)
    : null;
  draw();
  const made = el('div', { class: 'table' }, box,
    el('table', {}, el('thead', {}, el('tr', {}, heads)), body));
  // More rows, for a list that is fetched a page at a time: they are sorted and
  // filtered with the rest.
  made.add = (more) => { rows.push(...more); draw(); };
  return made;
}

function field(label, props) {
  return el('label', {}, label, el('input', props));
}

function list(text) {
  return text.split(',').map((s) => s.trim()).filter(Boolean);
}

// Shows a new agent token, once, with what is needed to use it.
function showCredentials(c) {
  const url = reachable(c.proxy).replace('http://', `http://${c.name}:${c.token}@`);
  const bundle = 'skeep-ca-bundle.pem';
  $('once').hidden = false;
  $('once').replaceChildren(
    el('strong', {}, `Token for ${c.name}. It is shown this once and not stored.`),
    el('pre', {}, c.token),
    'Try it, with a site this agent may reach:',
    el('pre', {}, `curl --proxy '${url}' https://example.com/`),
    'Where skeep adds a secret it answers with its own certificate, so a program must trust skeep\'s CA ' +
    'as well as the usual ones. This makes one file with both:',
    el('pre', {}, `curl -fsS ${location.origin}${c.ca} -o skeep-ca.pem && ` +
      `cat /etc/ssl/certs/ca-certificates.crt skeep-ca.pem > ${bundle}`),
    'Then, for curl and for a program:',
    el('pre', {}, `curl --proxy '${url}' --cacert ${bundle} https://example.com/\n` +
      `HTTPS_PROXY='${url}' SSL_CERT_FILE=${bundle} <program>`),
    me.admin ? el('p', { class: 'muted' }, 'The proxy\'s address in these is set under Settings.') : null,
    el('button', { onclick: () => { $('once').hidden = true; $('once').replaceChildren(); } }, 'Done'));
}

// The agent list shows counts only; one agent's secrets and network access are
// managed on its own screen.
async function agents() {
  if (selected) return agent(selected);
  const [all, allRules, settings] = await Promise.all([
    api('GET', 'agents'), api('GET', 'rules'), api('GET', 'settings')]);
  const rows = all.map((a) => {
    // A clone's rules are the ones that name its template.
    const own = allRules.filter((r) => r.agents && r.agents.includes(a.template || a.name)).length;
    return el('tr', {},
      el('td', { class: 'mono' }, link('/agents/' + encodeURIComponent(a.name), {}, () => open(a.name), a.name),
        a.template ? el('span', { class: 'muted' },
          ` clone of ${a.template}${a.expires ? ', until ' + new Date(a.expires).toLocaleString() : ''}`) : null),
      me.admin ? el('td', {}, ownerName(a.owner)) : null,
      el('td', {}, reach(a.access, settings.default_access)),
      el('td', {}, a.secrets.length),
      el('td', {}, own),
      el('td', { class: 'actions' }, el('button', { onclick: () => open(a.name) }, 'Manage')));
  });

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      act(async () => {
        const made = await api('POST', 'agents', {
          name: data.get('name'),
          access: data.get('access') || 'default',
          secrets: [],
        });
        selected = made.name;
        showCredentials(made);
      });
    },
  },
    el('h3', {}, 'New agent'),
    field('Name', { name: 'name', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,63}' }),
    me.rules ? el('label', {}, 'Other public sites', accessSelect('default', settings.default_access)) : null,
    el('div', {}, el('button', {}, 'Create agent')),
    el('p', { class: 'wide muted' },
      `It will belong to ${me.user ? 'you' : 'the system'}. Secrets and network access are set on its own screen.`));

  const head = ['Agent', me.admin ? 'Owner' : null, 'Other public sites', 'Secrets', 'Own rules', ''];
  return [table(head.filter((h) => h != null), rows), form];
}

const ALLOWED = 'allowed';
const BLOCKED = 'blocked';

// What an agent's setting comes to, given the default.
function reach(access, byDefault) {
  if (access === 'yes') return ALLOWED;
  if (access === 'no') return BLOCKED;
  return `${byDefault ? ALLOWED : BLOCKED} (default)`;
}

// Yes, No, or follow the default, for sites that no secret or rule approves.
function accessSelect(access, byDefault, onchange) {
  const option = (value, label) => el('option', { value, selected: value === access }, label);
  return el('select', { name: 'access', onchange },
    option('default', `Default (now ${byDefault ? ALLOWED : BLOCKED})`),
    option('yes', 'Yes'),
    option('no', 'No'));
}

function open(name) {
  selected = name;
  $('message').textContent = '';
  redraw();
}

// Whom a rule is for, in words.
function scope(r) {
  const who = [...(r.agents || []),
    ...(r.users || []).map((u) => 'every agent of ' + ownerName(u)),
    ...(r.groups || []).map((g) => 'every agent of group ' + g)];
  return who.length ? who.join(', ') : 'every agent';
}

// What a host sorts by: its labels from the right, so that every name of one
// domain comes together ("com.microsoft.update" beside "com.microsoft.login").
// An address sorts as it is written.
function byDomain(host, rest) {
  const name = String(host || '');
  const key = /^[\d.]+(\/\d+)?$/.test(name) || name.includes(':') ? name : name.split('.').reverse().join('.');
  return key + (rest ? ' ' + rest : '');
}

// A cell that shows a host, sorted by its domain.
function hostCell(host, text, rest) {
  return el('td', { class: 'mono', 'data-sort': byDomain(host, rest) }, text);
}

// A cell that lists where a secret is sent, sorted by the domains of its hosts:
// first by the one that comes first, then by the next. What it shows leads with
// the method, which is not what anyone sorts a destination by.
function bindingsCell(bindings, grant) {
  const keys = bindings.map((b) => byDomain(b.host, `${b.port}${b.path || ''}`))
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
  return el('td', { class: 'mono', 'data-sort': keys.join(' ') },
    bindings.map((b) => el('div', {}, describe(b, grant))));
}

function target(r) {
  return (r.host || r.cidr) + (r.ports ? ' : ' + r.ports.join(', ') : '');
}

// Reads a rule target and ports as typed into a form.
function ruleFrom(data) {
  const where = data.get('target').trim();
  const isCidr = /^[0-9a-fA-F:.]+(\/\d+)?$/.test(where) && (where.includes('/') || where.includes(':'));
  const rule = { action: data.get('action'), [isCidr ? 'cidr' : 'host']: where };
  if (data.get('ports')) rule.ports = list(data.get('ports')).map(Number);
  const description = (data.get('description') || '').trim();
  if (description) rule.description = description;
  return rule;
}

// One agent: what it may use and where it may connect.
async function agent(name) {
  const [all, known, allRules, settings] = await Promise.all([
    api('GET', 'agents'), api('GET', 'secrets'), api('GET', 'rules'), api('GET', 'settings')]);
  const a = all.find((x) => x.name === name);
  if (!a) {
    selected = null;
    return agents();
  }
  const put = (change) => act(() => api('PUT', 'agents/' + a.name, change));
  const back = link('/agents', {}, () => { selected = null; redraw(); }, '← All agents');

  const clones = all.filter((x) => x.template === a.name);
  const head = el('div', { class: 'bar' },
    el('h2', { class: 'mono' }, a.name),
    // A clone is its template's owner's, and an agent with clones stays whose it is.
    me.admin && !a.template && !clones.length
      ? el('label', { class: 'check' }, 'Owner',
        ownerSelect(a.owner, (owner) => act(() => api('PUT', `agents/${a.name}/owner`, { owner }))))
      : null,
    a.template ? null : el('button', {
      onclick: () => {
        const name = prompt(`A copy of ${a.name} starts with ${a.name}'s secrets and network access, ` +
          'and is changed on its own from then on. Its name:');
        if (name && name.trim()) {
          act(async () => {
            const made = await api('POST', `agents/${a.name}/copy`, { name: name.trim() });
            selected = made.name;
            showCredentials(made);
          });
        }
      },
    }, 'Copy'),
    a.template ? null : el('button', {
      onclick: () => {
        const suffix = prompt(`A clone of ${a.name} has its own name and token, and ` +
          `${a.name}'s secrets and network access, whatever they come to be. ` +
          `It is named ${a.name}-SUFFIX. The suffix (leave empty for a random one):`);
        if (suffix !== null) {
          act(async () => showCredentials(
            await api('POST', `agents/${a.name}/clones`, suffix.trim() ? { suffix: suffix.trim() } : {})));
        }
      },
    }, 'Clone'),
    a.template ? el('button', {
      onclick: () => confirm(`Make ${a.name} independent of ${a.template}? It keeps its token and starts with ` +
        `${a.template}'s secrets and network access as they are now. From then on it is changed on its own, ` +
        `is not deleted with ${a.template}` + (a.expires ? ', and does not expire' : '') + '. This is not undone.') &&
        act(() => api('POST', `agents/${a.name}/detach`)),
    }, 'Make independent') : null,
    el('button', {
      onclick: () => confirm(`Replace the token of ${a.name}? The old one stops working.`) &&
        act(async () => showCredentials(await api('POST', `agents/${a.name}/token`))),
    }, 'New token'),
    el('button', {
      class: 'danger',
      onclick: () => confirm(`Delete agent ${a.name}` +
        (clones.length ? ` and its ${clones.length} clone${clones.length > 1 ? 's' : ''}?` : '?')) &&
        act(async () => {
          await api('DELETE', 'agents/' + a.name);
          selected = null;
          // Its address is of nothing now, and is not one to come back to.
          history.replaceState(null, '', address());
        }),
    }, 'Delete agent'));

  // A clone has nothing of its own to change: what it may use and reach is its
  // template's, and is changed there.
  if (a.template) {
    return [back, head, el('p', {}, 'A clone of ',
      link('/agents/' + encodeURIComponent(a.template), { class: 'mono' }, () => open(a.template), a.template),
      '. Its secrets and network access are that agent\'s, and change when that agent\'s do. ' +
      'Only its token and its name are its own.',
      a.expires ? ` It is deleted at ${new Date(a.expires).toLocaleString()}.` : '')];
  }

  // Secrets: only the granted ones are listed; another is found by typing its name.
  // The agent's owner may grant what they hold. An administrator may grant anything.
  const grants = a.secrets.map(grantOf);
  const setGrants = (next) => put({ secrets: next.map(grantText) });
  const granted = grants.map((g) => ({
    name: g.name, bindings: [], held: false, ...known.find((s) => s.name === g.name), grant: g,
  }));
  const others = known.filter((s) => s.held && !grants.some((g) => g.name === s.name));
  const secretRows = granted.map((s) => el('tr', {},
    el('td', { class: 'mono' }, s.name),
    el('td', {}, me.admin || (s.held && !s.grant.stays)
      ? [methodBoxes(s.grant.methods, (words) => {
        if (!words.length) {
          $('message').textContent = 'Tick Read or Write, or name a method. To take the secret away, withdraw it.';
          return;
        }
        setGrants(grants.map((g) => (g.name === s.name ? { ...g, methods: expand(words) } : g)));
      }), me.admin ? staysBox(s.grant.stays, (stays) =>
        setGrants(grants.map((g) => (g.name === s.name ? { ...g, stays } : g)))) : null]
      : el('span', { class: 'muted' }, `${methods(s.grant.methods)}: granted by an administrator`)),
    bindingsCell(s.bindings, s.grant),
    el('td', { class: 'actions' }, el('button', {
      class: 'danger', onclick: () => setGrants(grants.filter((g) => g.name !== s.name)),
    }, 'Withdraw'))));
  const grant = el('form', {
    class: 'inline',
    onsubmit: (e) => {
      e.preventDefault();
      const pick = new FormData(e.target).get('secret').trim();
      if (!others.some((s) => s.name === pick)) {
        $('message').textContent = `No secret named ${pick} is left to grant.`;
        return;
      }
      const words = wordsIn(e.target);
      if (!words.length) {
        $('message').textContent = 'Tick Read or Write, or name a method.';
        return;
      }
      const stays = !!e.target.elements.stays && e.target.elements.stays.checked;
      setGrants([...grants, { name: pick, methods: expand(words), stays }]);
    },
  },
    el('input', { name: 'secret', list: 'grantable', required: true, autocomplete: 'off',
      placeholder: others.length ? `Find a secret (${others.length} more)` : 'No more secrets' }),
    el('datalist', { id: 'grantable' }, others.map((s) => el('option', { value: s.name }))),
    methodBoxes(READ),
    me.admin ? staysBox(false) : null,
    el('button', { disabled: !others.length }, 'Grant'));

  // Network: rules naming this agent can be changed here; the rest are shown so the
  // whole picture is on one screen.
  const mine = allRules.filter((r) => r.agents && r.agents.includes(a.name));
  const everyone = allRules.filter((r) => !r.agents && !r.users && !r.groups);
  // A user is shown only the groups of a rule that they are in themselves.
  const owner = people.find((u) => u.id === a.owner);
  const inGroup = (g) => (owner ? owner.groups.includes(g) : !me.admin);
  const forOwner = a.owner == null ? [] : allRules.filter((r) =>
    (r.users || []).includes(a.owner) || (r.groups || []).some(inGroup));
  const ruleRows = mine.map((r) => {
    const shared = r.agents.filter((n) => n !== a.name);
    let action = el('span', { class: 'muted' }, 'set by an administrator');
    if (r.mine) {
      action = shared.length
        ? el('span', { class: 'muted' }, 'shared: change it under Rules')
        : [el('button', { onclick: () => show('Rules', r) }, 'Edit'), ' ',
          el('button', { class: 'danger', onclick: () => act(() => api('DELETE', 'rules/' + r.id)) }, 'Remove')];
    }
    return el('tr', {},
      el('td', { class: r.action }, r.action),
      hostCell(r.host || r.cidr, target(r), (r.ports || []).join(',')),
      el('td', { class: 'muted' }, shared.length ? 'also ' + shared.join(', ') : ''),
      el('td', { class: 'muted' }, r.description || ''),
      el('td', { class: 'actions' }, action));
  });
  const addRule = el('form', {
    class: 'inline',
    onsubmit: (e) => {
      e.preventDefault();
      const rule = ruleFrom(new FormData(e.target));
      rule.agents = [a.name];
      act(() => api('POST', 'rules', rule));
    },
  },
    el('select', { name: 'action' }, el('option', {}, 'allow'), el('option', {}, 'deny')),
    el('input', { name: 'target', required: true, placeholder: 'host, *.domain, api*.domain or 10.0.0.0/8' }),
    el('input', { name: 'ports', placeholder: 'ports (any)' }),
    el('input', { name: 'description', maxlength: 256, placeholder: 'description (optional)' }),
    el('button', {}, 'Add'));

  const implied = granted.flatMap((s) => s.bindings.map((b) => el('tr', {},
    el('td', { class: 'intercept' }, 'allow'),
    hostCell(b.host, `${b.host} : ${b.port}`, b.port),
    el('td', { class: 'muted' }, 'secret ' + s.name +
      (s.owner != null ? ' (a user\'s: public addresses, or where a rule allows)' : '')))));
  const inherited = everyone.map((r) => el('tr', {},
    el('td', { class: r.action }, r.action),
    hostCell(r.host || r.cidr, target(r), (r.ports || []).join(',')),
    el('td', { class: 'muted' }, 'every agent')))
    .concat(forOwner.map((r) => el('tr', {},
      el('td', { class: r.action }, r.action),
      hostCell(r.host || r.cidr, target(r), (r.ports || []).join(',')),
      el('td', { class: 'muted' }, (r.users || []).includes(a.owner)
        ? 'every agent of ' + ownerName(a.owner)
        : 'every agent of group ' + (r.groups || []).filter(inGroup).join(', ')))));

  return [
    back, head,
    el('h3', {}, `Secrets (${granted.length})`),
    granted.length ? table(['Secret', 'Granted for', 'Used on', ''], secretRows) : el('p', { class: 'muted' }, 'None granted.'),
    grant,
    el('h3', {}, 'Network access'),
    me.rules
      ? el('label', { class: 'check' }, 'May reach public sites that no secret or rule approves:',
        accessSelect(a.access, settings.default_access, (e) => put({ access: e.target.value })))
      : el('p', {}, `Public sites that no secret or rule approves: ${reach(a.access, settings.default_access)}.`),
    el('p', { class: 'muted' }, me.rules
      ? 'Private addresses always need an allow rule.'
      : 'An administrator decides where your agents may connect.'),
    mine.length ? table(['', 'Destination', '', 'Description', ''], ruleRows) : el('p', { class: 'muted' }, 'No rules of its own.'),
    me.rules ? addRule : null,
    implied.length || inherited.length ? el('details', {},
      el('summary', {}, `Also applies (${implied.length + inherited.length}): from its secrets, and from rules for every agent or for its owner`),
      table(['', 'Destination', 'Why'], [...implied, ...inherited])) : null,
    el('p', { class: 'muted' }, 'A deny beats everything. An allow passes the connection through untouched.'),
  ];
}

// "Read" and "write" are names for sets of methods. Write includes read.
const READ = ['GET', 'HEAD', 'OPTIONS'];
const WRITE = [...READ, 'POST', 'PUT', 'PATCH', 'DELETE'];

// Turns words as the server keeps them (methods, `read`, `write`, `*`) into the
// methods they stand for. No list, or a `*`, is every method: null.
function expand(words) {
  if (!words || words.includes('*')) return null;
  const set = [];
  for (const word of words) {
    const lower = word.toLowerCase();
    const named = lower === 'read' ? READ : lower === 'write' ? WRITE : [word.toUpperCase()];
    for (const m of named) if (!set.includes(m)) set.push(m);
  }
  return set;
}

// How a set of methods reads on the page.
function methods(set) {
  if (!set) return 'any method';
  if (!set.length) return 'no method';
  const has = (group) => group.every((m) => set.includes(m));
  const group = has(WRITE) ? WRITE : has(READ) ? READ : [];
  const rest = set.filter((m) => !group.includes(m));
  const name = group === WRITE ? ['read', 'write'] : group === READ ? ['read'] : [];
  return [...name, ...rest].join(', ');
}

// What both sets allow.
function both(a, b) {
  if (!a) return b;
  if (!b) return a;
  return a.filter((m) => b.includes(m));
}

// The box an administrator ticks for a grant that stays whatever the agent's owner
// holds. Without it a grant is the owner's: they must hold the secret, and it goes
// when they stop.
function staysBox(checked, onchange) {
  return el('label', { class: 'check', title: 'Keep this grant even when the agent\'s owner does not hold the secret' },
    el('input', {
      type: 'checkbox', name: 'stays', checked,
      onchange: onchange ? (e) => onchange(e.target.checked) : null,
    }), 'Stays');
}

// A grant is written `name` (every method) or `name:` and the methods.
// A `!` after it marks a grant an administrator made to stay whatever the agent's
// owner holds; sent back as it is, it is kept.
function grantOf(text) {
  const stays = text.endsWith('!');
  if (stays) text = text.slice(0, -1);
  const at = text.indexOf(':');
  if (at < 0) return { name: text, methods: null, stays };
  return { name: text.slice(0, at), methods: expand(text.slice(at + 1).split(',')), stays };
}

function grantText(g) {
  return (g.methods ? `${g.name}:${g.methods.join(',')}` : g.name) + (g.stays ? '!' : '');
}

// The Read and Write boxes and a field for other methods. The set meant is
// everything the three name together; `*` in the field is every method.
// `onchange`, when given, is called with the words after each change.
function methodBoxes(set, onchange) {
  const has = (group) => !set || group.every((m) => set.includes(m));
  const write = has(WRITE);
  const read = write || has(READ);
  const covered = write ? WRITE : read ? READ : [];
  const other = set ? set.filter((m) => !covered.includes(m)).join(', ') : '*';
  const box = el('span', { class: 'methods' });
  const changed = () => onchange && onchange(wordsIn(box));
  const r = el('input', { type: 'checkbox', name: 'read', checked: read });
  const w = el('input', { type: 'checkbox', name: 'write', checked: write });
  const o = el('input', { name: 'other', value: other, placeholder: 'other methods', size: '14',
    title: 'More methods, with commas between. * is every method.', autocomplete: 'off' });
  o.addEventListener('change', changed);
  // Ticking Write ticks Read; unticking Read unticks Write. Unticking a box on a
  // set that was every method drops the `*`, or the box would mean nothing.
  const unticked = (input) => { if (!input.checked && o.value.trim() === '*') o.value = ''; };
  w.addEventListener('change', () => { if (w.checked) r.checked = true; unticked(w); changed(); });
  r.addEventListener('change', () => { if (!r.checked) w.checked = false; unticked(r); changed(); });
  box.append(
    el('label', { title: READ.join(', ') }, r, 'Read'),
    el('label', { title: 'Read, and ' + WRITE.slice(READ.length).join(', ') }, w, 'Write'),
    o);
  return box;
}

// The words chosen in a `methodBoxes`, or in a form that holds one.
function wordsIn(box) {
  const input = (name) => box.querySelector(`input[name=${name}]`);
  const words = list(input('other').value);
  if (input('write').checked) words.unshift('write');
  else if (input('read').checked) words.unshift('read');
  return words;
}

// Where a secret is injected. With a grant, the methods are those that the binding
// and the grant both allow.
function describe(b, grant) {
  const where = `${b.host}:${b.port}${b.path || ''}`;
  const how = `${b.header}: ${b.format.replace('{secret}', '•••')}`;
  let set = expand(b.methods);
  if (grant) set = both(set, grant.methods);
  if (set && !set.length) return `never: the grant and ${where} share no method`;
  return `${set ? methods(set) + ' → ' : ''}${where} → ${how}`;
}

// The fields of one binding, filled from `b` when one is being edited.
function bindingFields(b) {
  b = b || { port: 443, header: 'Authorization', format: 'Bearer {secret}', methods: ['write'] };
  return [
    field('Host (api.example.com, *.example.com or api*.example.com)', { name: 'host', required: true, value: b.host }),
    field('Port', { name: 'port', type: 'number', value: String(b.port), min: '1', max: '65535' }),
    field('Path prefix (optional)', { name: 'path', placeholder: '/v1', value: b.path }),
    field('Header', { name: 'header', required: true, value: b.header }),
    field('Format', { name: 'format', value: b.format }),
    el('div', { class: 'wide' }, 'Methods ', methodBoxes(expand(b.methods))),
  ];
}

// Reads a binding back out of a form made with `bindingFields`.
function bindingFrom(form) {
  const data = new FormData(form);
  const binding = {
    host: data.get('host').trim(),
    port: Number(data.get('port')) || 443,
    header: data.get('header').trim(),
    format: data.get('format') || '{secret}',
  };
  if (data.get('path')) binding.path = data.get('path');
  const words = wordsIn(form);
  if (!words.length) throw new Error('Tick Read or Write, or name a method.');
  // Every method is said by leaving the list out.
  if (!words.includes('*')) binding.methods = expand(words);
  return binding;
}

// How a secret stands to the person looking at it.
function standing(s) {
  if (me.admin) {
    if (s.owner != null) return ownerName(s.owner);
    const with_ = [s.shared ? 'every user' : null, ...s.users.map(ownerName), ...s.groups.map((g) => 'group ' + g)]
      .filter(Boolean);
    return with_.length ? `system, shared with ${with_.join(', ')}` : 'system';
  }
  if (s.mine) return 'yours';
  return s.held ? 'shared with you' : 'granted to your agent by an administrator';
}

async function secrets() {
  if (selected) return secret(selected);
  const all = await api('GET', 'secrets');
  const rows = all.map((s) => el('tr', {},
    el('td', { class: 'mono' }, link('/secrets/' + encodeURIComponent(s.name), {}, () => open(s.name), s.name)),
    el('td', {}, standing(s)),
    bindingsCell(s.bindings),
    el('td', {}, s.agents.length),
    el('td', { class: 'actions' }, el('button', { onclick: () => open(s.name) }, s.mine ? 'Edit' : 'View'))));

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      // The same request replaces a secret, and a replaced value cannot be got back.
      if (all.some((s) => s.name === data.get('name'))) {
        $('message').textContent = `There is already a secret named ${data.get('name')}. Edit it, or pick another name.`;
        return;
      }
      act(async () => {
        await api('PUT', 'secrets/' + data.get('name'), { value: data.get('value'), bindings: [bindingFrom(e.target)] });
        drafted = null;
        e.target.reset();
      });
    },
  },
    el('h3', {}, 'New secret'),
    field('Name', { name: 'name', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,63}' }),
    field('Value (never shown again)', { name: 'value', type: 'password', required: true, autocomplete: 'off' }),
    bindingFields(drafted && drafted.binding),
    el('div', {}, el('button', {}, 'Save secret')),
    el('p', { class: 'wide muted' }, me.user
      ? 'It will be yours: only your agents can be granted it.' +
        (me.admin ? ' To share it, open it and give it to the system.' : '')
      : 'It will belong to the system.'));

  return [table(['Secret', me.admin ? 'Owner' : 'Whose', 'Injected into', 'Agents', ''], rows), form];
}

// Who holds a system secret besides administrators.
function sharing(s) {
  const save = (change) => act(() => api('PUT', `secrets/${s.name}/sharing`, change));
  const toggle = (id, on) => save({ users: on ? [...s.users, id] : s.users.filter((u) => u !== id) });
  const admitted = people.filter((u) => u.admitted || s.users.includes(u.id));
  return [
    el('h3', {}, 'Shared with'),
    el('p', { class: 'muted' },
      'Whoever it is shared with may grant it to their own agents. An administrator may grant it to any agent.'),
    el('label', { class: 'check' },
      el('input', { type: 'checkbox', checked: s.shared, onchange: (e) => save({ shared: e.target.checked }) }),
      'Every user'),
    el('div', { class: 'checks' }, admitted.map((u) => el('label', {},
      el('input', { type: 'checkbox', checked: s.users.includes(u.id), onchange: (e) => toggle(u.id, e.target.checked) }),
      called(u))), admitted.length ? null : el('span', { class: 'muted' }, 'No users yet.')),
    el('form', {
      class: 'inline',
      onsubmit: (e) => { e.preventDefault(); save({ groups: list(e.target.elements.groups.value) }); },
    },
      el('input', { name: 'groups', value: s.groups.join(', '), autocomplete: 'off',
        placeholder: 'groups from the sign-in provider, with commas between' }),
      el('button', {}, 'Save groups')),
  ];
}

// One secret: its value can be replaced, and each place it is injected can be
// changed, removed or added to.
async function secret(name) {
  const s = (await api('GET', 'secrets')).find((x) => x.name === name);
  if (!s) {
    selected = null;
    return secrets();
  }
  const back = link('/secrets', {}, () => { selected = null; redraw(); }, '← All secrets');
  const granted = [
    el('h3', {}, `Granted to (${s.agents.length})`),
    s.agents.length
      ? el('p', { class: 'mono' }, s.agents.join(', '))
      : el('p', { class: 'muted' }, 'No agent. Grant it on an agent\'s screen.'),
  ];
  if (!s.mine) {
    // Held or merely granted: it can be looked at and used, not changed.
    return [
      back,
      el('div', { class: 'bar' }, el('h2', { class: 'mono' }, s.name)),
      el('p', {}, `This secret is ${standing(s)}. Only its owner or an administrator can change it.`),
      el('h3', {}, `Injected into (${s.bindings.length})`),
      el('div', { class: 'mono' }, s.bindings.map((b) => el('div', {}, describe(b)))),
      ...granted,
    ];
  }
  const save = (bindings) => act(() => api('PUT', 'secrets/' + s.name, { bindings: bindings() }));
  const head = el('div', { class: 'bar' },
    el('h2', { class: 'mono' }, s.name),
    me.admin
      ? el('label', { class: 'check' }, 'Owner',
        ownerSelect(s.owner, (owner) => act(() => api('PUT', `secrets/${s.name}/owner`, { owner }))))
      : null,
    el('button', {
      class: 'danger',
      onclick: () => confirm(`Delete secret ${s.name}? Agents lose it.`) &&
        act(async () => {
          await api('DELETE', 'secrets/' + s.name);
          selected = null;
          history.replaceState(null, '', address());
        }),
    }, 'Delete secret'));

  const value = el('form', {
    class: 'inline',
    onsubmit: (e) => {
      e.preventDefault();
      const input = e.target.elements.value;
      act(async () => {
        await api('PUT', 'secrets/' + s.name, { value: input.value });
        $('message').textContent = 'The value was replaced.';
      });
    },
  },
    el('input', { name: 'value', type: 'password', required: true, autocomplete: 'off',
      placeholder: 'New value (the current one cannot be shown)' }),
    el('button', {}, 'Replace value'));

  const forms = s.bindings.map((b, i) => el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const form = e.target;
      save(() => s.bindings.map((old, j) => (j === i ? bindingFrom(form) : old)));
    },
  },
    bindingFields(b),
    el('div', {},
      el('button', {}, 'Save'), ' ',
      el('button', {
        type: 'button', class: 'danger', disabled: s.bindings.length === 1,
        title: s.bindings.length === 1 ? 'A secret is injected somewhere; delete the secret instead.' : null,
        onclick: () => save(() => s.bindings.filter((_, j) => j !== i)),
      }, 'Remove'))));

  const add = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const form = e.target;
      save(() => [...s.bindings, bindingFrom(form)]);
    },
  },
    el('h3', {}, 'Inject it somewhere else too'),
    bindingFields(),
    el('div', {}, el('button', {}, 'Add')));

  let shared = [];
  if (me.admin) {
    shared = s.owner == null ? sharing(s) : [
      el('h3', {}, 'Shared with'),
      el('p', { class: 'muted' },
        `No one: it belongs to ${ownerName(s.owner)}, and only their agents can be granted it. ` +
        'Give it to the system (Owner, above) to share it with users or groups.'),
    ];
  }
  return [
    back, head,
    el('h3', {}, 'Value'), value,
    el('h3', {}, `Injected into (${s.bindings.length})`), ...forms,
    add,
    ...shared,
    ...granted,
  ];
}

async function rules() {
  const [all, settings, known] = await Promise.all([
    api('GET', 'rules'), api('GET', 'settings'), api('GET', 'agents')]);
  const byDefault = el('div', { class: 'setting' },
    el('label', { class: 'check' },
      el('input', {
        type: 'checkbox', checked: settings.default_access, disabled: !me.admin,
        onchange: (e) => act(() => api('PUT', 'settings', { default_access: e.target.checked })),
      }),
      el('strong', {}, 'Default access: '),
      'agents may reach any public site, not only the ones a secret or a rule approves.'),
    el('p', { class: 'muted' }, me.admin
      ? 'Each agent follows this unless its own screen says Yes or No. Private addresses always need an allow rule.'
      : 'Set by an administrator.'));
  // The rule the address names: opened in the form when it is the caller's to
  // change, and marked in the list either way.
  const asked = editing ? editing.id : null;
  const rows = all.map((r) => el('tr', { class: r.id === asked ? 'marked' : '' },
    el('td', {}, r.id),
    el('td', { class: r.action }, r.action),
    hostCell(r.host || r.cidr, r.host || r.cidr),
    el('td', {}, r.ports ? r.ports.join(', ') : 'any'),
    el('td', {}, scope(r)),
    el('td', {}, r.description || ''),
    me.admin ? el('td', {}, ownerName(r.owner)) : null,
    el('td', { class: 'actions' }, r.mine
      ? [el('button', { onclick: () => { editing = r; redraw(); } }, 'Edit'), ' ',
        el('button', { class: 'danger', onclick: () => act(() => api('DELETE', 'rules/' + r.id)) }, 'Delete')]
      : el('span', { class: 'muted' }, 'set by an administrator'))));

  // The rule the address names, as it is now; gone if someone deleted it meanwhile.
  // It stays named, and marked in the list, whether or not it is the caller's to
  // change; the form changes it only when it is.
  editing = (editing && all.find((r) => r.id === editing.id)) || null;
  const old = editing && editing.mine ? editing : null;
  const was = old || (drafted && drafted.rule) || {};
  const choice = (value) => el('option', { selected: was.action === value }, value);
  // The agents to pick from: the ones the caller sees, but no clone, whose rules
  // are its template's, and any the rule or the draft names, so that a name the list does not have is shown and not dropped
  // unseen. A rule someone may change names no agent hidden from them: a user's
  // rule is about their own agents (the store keeps it so when an agent is given
  // away), and an administrator sees every agent.
  const picks = [...new Set([...known.filter((a) => !a.template).map((a) => a.name), ...(was.agents || [])])]
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));

  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      const rule = ruleFrom(data);
      // A list that was not touched goes back as it was, not as it reads with commas
      // between: a name with a comma in it would come back as two other names.
      const names = (field, had) => (had && data.get(field) === had.join(', ') ? had : list(data.get(field)));
      // Agents are picked from the ones there are, never typed.
      if (data.getAll('agent').length) rule.agents = data.getAll('agent');
      else if (!me.admin) {
        $('message').textContent = 'Pick at least one of your agents.';
        return;
      }
      if (data.getAll('user').length) rule.users = data.getAll('user');
      if (data.get('groups')) rule.groups = names('groups', was.groups);
      const everyone = (r) => !r.agents && !r.users && !r.groups;
      if (old && !everyone(old) && everyone(rule)
        && !confirm(`This makes rule ${old.id} a rule for every agent. Is that meant?`)) return;
      act(async () => {
        if (old) await api('PUT', 'rules/' + old.id, rule);
        else await api('POST', 'rules', rule);
        editing = null;
        drafted = null;
        e.target.reset();
      });
    },
  },
    el('h3', {}, old ? `Change rule ${old.id}` : 'New rule'),
    !old && drafted && drafted.rule
      ? el('p', { class: 'wide muted' },
        'Filled in from the activity list and not saved yet. The name is the one the agent asked for: an allow ' +
        'rule for a name holds wherever that name leads, a private address included, so allow only a name whose ' +
        'owner you trust.' +
        (drafted.clone ? ` ${drafted.clone} is a clone, so the rule is for its template and every clone of it.` : ''))
      : null,
    el('label', {}, 'Action', el('select', { name: 'action' }, choice('allow'), choice('deny'))),
    field('Host, *.domain, api*.domain or address range', {
      name: 'target', required: true, placeholder: '10.0.0.0/8', value: was.host || was.cidr }),
    field('Ports (optional)', { name: 'ports', placeholder: '443, 8443', value: (was.ports || []).join(', ') }),
    el('div', { class: 'wide' }, me.admin ? 'Agents (none picked: every agent): ' : 'Your agents: ',
      picks.length
        ? el('span', { class: 'checks many' }, picks.map((name) => el('label', {},
          el('input', { type: 'checkbox', name: 'agent', value: name, checked: (was.agents || []).includes(name) }),
          name)))
        : el('span', { class: 'muted' }, 'there are no agents yet')),
    me.admin && people.some((u) => u.admitted || (was.users || []).includes(u.id))
      ? el('div', { class: 'wide' }, 'Every agent of: ', el('span', { class: 'checks' },
        people.filter((u) => u.admitted || (was.users || []).includes(u.id)).map((u) => el('label', {},
          el('input', { type: 'checkbox', name: 'user', value: u.id, checked: (was.users || []).includes(u.id) }),
          called(u)))))
      : null,
    me.admin
      ? el('label', { class: 'wide' }, 'Every agent of these groups (optional)',
        el('input', { name: 'groups', autocomplete: 'off', value: (was.groups || []).join(', '),
          placeholder: 'groups from the sign-in provider, with commas between' }))
      : null,
    el('label', { class: 'wide' }, 'Description (optional)',
      el('input', { name: 'description', maxlength: 256, value: was.description,
        placeholder: 'what this rule is for' })),
    el('div', {}, el('button', {}, old ? 'Save rule' : 'Add rule'), old ? ' ' : null,
      old ? el('button', { type: 'button', onclick: () => { editing = null; redraw(); } }, 'Cancel') : null),
    el('p', { class: 'wide muted' },
      'A deny rule beats everything. An allow rule passes the connection through untouched, ' +
      'and is how a private address is opened. A user\'s own secret reaches a private address only ' +
      'when an allow rule covers that user or agent.'));

  const head = ['Id', 'Action', 'Target', 'Ports', 'Agents', 'Description', me.admin ? 'Made by' : null, ''];
  return [
    byDefault,
    table(head.filter((h) => h != null), rows),
    me.rules ? form : el('p', { class: 'muted' }, 'An administrator decides where your agents may connect.'),
  ];
}

// Everyone who has signed in. Someone new waits here until they are admitted.
async function users() {
  const put = (u, change) => act(() => api('PUT', 'users/' + encodeURIComponent(u.id), change));
  const rows = people.map((u) => el('tr', {},
    el('td', {}, u.name || u.label,
      u.name && u.label !== u.id ? el('div', { class: 'muted' }, u.label) : null,
      (u.name || u.label) === u.id ? null : el('div', { class: 'muted mono' }, u.id)),
    el('td', {}, u.groups.join(', '), u.groups.length ? el('div', {}, el('button', {
      title: 'Forget these, so that a sign-in that names no groups is accepted',
      onclick: () => confirm(`Forget the groups ${called(u)} had when they last signed in?`) &&
        act(() => api('DELETE', 'users/' + encodeURIComponent(u.id) + '/groups')),
    }, 'Clear')) : null),
    el('td', { 'data-sort': u.admitted ? 'yes' : 'no' }, el('input', {
      type: 'checkbox', checked: u.admitted, onchange: (e) => put(u, { admitted: e.target.checked }),
    })),
    el('td', { 'data-sort': u.rules ? 'yes' : 'no' }, el('input', {
      type: 'checkbox', checked: u.rules, onchange: (e) => put(u, { rules: e.target.checked }),
    })),
    el('td', {}, u.agents),
    el('td', {}, u.secrets),
    el('td', { 'data-sort': u.seen }, new Date(u.seen).toLocaleString()),
    el('td', { class: 'actions' }, el('button', {
      class: 'danger',
      onclick: () => confirm(`Delete ${called(u)}, with their ${u.agents} agents and ${u.secrets} secrets?`) &&
        act(() => api('DELETE', 'users/' + encodeURIComponent(u.id))),
    }, 'Delete'))));
  return [
    el('p', { class: 'muted' },
      'Someone who signs in for the first time waits here until you admit them. Administrators are named in ' +
      'the configuration and are always admitted. A user who is no longer admitted cannot sign in; their ' +
      'agents go on working until they are deleted.'),
    table(['User', 'Groups', 'Admitted', 'May define network access', 'Agents', 'Secrets', 'Last signed in', ''], rows),
  ];
}

function time(t) {
  return new Date(t).toLocaleTimeString();
}

// Shows a new provisioner token, once.
function showProvisioner(p) {
  $('once').hidden = false;
  $('once').replaceChildren(
    el('strong', {}, `Provisioner token ${p.name}. It is shown this once and not stored.`),
    el('pre', {}, p.token),
    `It makes clones of ${p.templates.join(', ')}, lists and deletes them, and replaces their tokens:`,
    el('pre', {}, `curl -H 'Authorization: Bearer ${p.token}' -X POST ` +
      `${location.origin}/api/v1/agents/${p.templates[0]}/clones -d '{"suffix":"SESSION"}'`),
    el('button', { onclick: () => { $('once').hidden = true; $('once').replaceChildren(); } }, 'Done'));
}

// Provisioner tokens: API tokens for a program that makes a clone for each session.
async function provisioners() {
  const [all, known] = await Promise.all([api('GET', 'provisioners'), api('GET', 'agents')]);
  // A template is an agent that is not itself a clone.
  const templates = known.filter((a) => !a.template).map((a) => a.name);
  const rows = all.map((p) => el('tr', {},
    el('td', { class: 'mono' }, p.name),
    el('td', { class: 'mono' }, p.templates.join(', ')),
    el('td', {}, known.filter((a) => p.templates.includes(a.template)).length),
    el('td', { 'data-sort': p.created }, new Date(p.created).toLocaleString()),
    el('td', { class: 'actions' }, el('button', {
      class: 'danger',
      onclick: () => confirm(`Delete provisioner token ${p.name}? Whatever holds it can make no more clones. ` +
        'The clones it made stay until they expire or are deleted.') &&
        act(() => api('DELETE', 'provisioners/' + encodeURIComponent(p.name))),
    }, 'Delete'))));
  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      const picked = data.getAll('template');
      if (!picked.length) {
        $('message').textContent = 'Pick at least one agent for it to make clones of.';
        return;
      }
      act(async () => showProvisioner(
        await api('POST', 'provisioners', { name: data.get('name'), templates: picked })));
    },
  },
    el('h3', {}, 'New provisioner token'),
    field('Name', { name: 'name', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,63}' }),
    el('div', { class: 'wide' }, 'May make clones of: ',
      templates.length
        ? el('span', { class: 'checks many' }, templates.map((name) => el('label', {},
          el('input', { type: 'checkbox', name: 'template', value: name }), name)))
        : el('span', { class: 'muted' }, 'there are no agents yet')),
    el('div', {}, el('button', {}, 'Create token')),
    el('p', { class: 'wide muted' },
      'For a program that makes an agent for each session. With this token it can make clones of the agents ' +
      'picked here, list and delete those clones and replace their tokens, and nothing else. A clone has its ' +
      'template\'s secrets and network access, and every clone made this way expires.'));
  return [
    el('h3', {}, 'Provisioner tokens'),
    all.length ? table(['Token', 'Makes clones of', 'Clones of those', 'Created', ''], rows)
      : el('p', { class: 'muted' }, 'None yet.'),
    form,
  ];
}

async function settings() {
  const now = await api('GET', 'settings');
  const form = el('form', {
    class: 'add',
    onsubmit: (e) => {
      e.preventDefault();
      const address = new FormData(e.target).get('address').trim();
      act(async () => {
        const set = await api('PUT', 'settings', { proxy_address: address });
        status.proxy = set.proxy;
        $('proxy-url').textContent = reachable(set.proxy);
      });
    },
  },
    el('h3', {}, 'Proxy address'),
    el('label', { class: 'wide' }, 'The name or address, and port, that agents reach the proxy at',
      el('input', { name: 'address', autocomplete: 'off', value: now.proxy_address, placeholder: 'skeep.example.com:3128' })),
    el('div', {}, el('button', {}, 'Save')),
    el('p', { class: 'wide muted' },
      `The proxy listens on ${now.listens}. What is set here is what a new agent's instructions and the ` +
      `top of this page show; it changes nothing the proxy does. Agents are now told ${reachable(now.proxy)}. ` +
      'Leave it empty to show the address the proxy listens on.'));
  return [form, ...await provisioners()];
}

// Text that speaks of a rule by its number, with each such mention a link to the rule.
function ruleLinks(text) {
  return String(text).split(/(\brule \d+)/).map((part) => {
    const found = /^rule (\d+)$/.exec(part);
    if (!found) return part;
    const id = Number(found[1]);
    return link('/rules/' + id, {}, () => show('Rules', { id }), part);
  });
}

async function activity() {
  const [all, known] = await Promise.all([api('GET', 'activity?limit=1000'), api('GET', 'agents')]);
  // A rule names a clone's template, never the clone, and is then for every clone of it.
  const clone = (name) => known.find((a) => a.name === name && a.template);
  // A line leads to the form for a rule or a secret about where it went, filled
  // in and not sent. The name on the line is whatever the agent asked for: it is
  // for the person to read before they approve it.
  const allow = (e) => show('Rules', null, {
    rule: {
      action: 'allow', host: e.host, ports: [e.port], agents: [(clone(e.agent) || { template: e.agent }).template],
    },
    clone: clone(e.agent) ? e.agent : null,
  });
  const inject = (e) => show('Secrets', null, {
    // A secret is only ever added inside TLS: a line of plain HTTP leads to the
    // site's HTTPS port, not to a binding that would add nothing and refuse the rest.
    binding: {
      host: e.host, port: e.decision === 'plain' ? 443 : e.port,
      header: 'Authorization', format: 'Bearer {secret}', methods: ['write'],
    },
  });
  return [
    el('p', { class: 'muted' }, 'What the proxy has just done, newest first. Only the most recent 500 are kept, in memory.'),
    table(['Time', 'Agent', 'Destination', 'Decision', 'Detail', ''], all.map((e) => el('tr', {},
      el('td', { 'data-sort': e.time }, time(e.time)),
      el('td', { class: 'mono' }, e.agent),
      hostCell(e.host, `${e.host}:${e.port}`, e.port),
      el('td', { class: e.decision }, e.decision),
      el('td', { class: 'mono' }, ruleLinks(e.detail)),
      el('td', { class: 'actions' },
        me.rules ? el('button', { title: 'Start an allow rule for this agent and destination', onclick: () => allow(e) },
          'Allow…') : null,
        me.rules ? ' ' : null,
        el('button', { title: 'Start a secret that is sent to this destination', onclick: () => inject(e) },
          'Secret…'))))),
  ];
}

async function audit() {
  const PAGE = 200;
  const row = (a) => el('tr', {},
    el('td', { 'data-sort': a.time }, new Date(a.time).toLocaleString()),
    el('td', {}, a.actor),
    el('td', {}, a.action),
    el('td', { class: 'mono' }, a.target),
    el('td', { class: 'mono' }, a.detail));
  let last = await api('GET', `audit?limit=${PAGE}`);
  const list = table(['Time', 'Who', 'Action', 'Target', 'Detail'], last.map(row));
  // Everything is reachable: each press brings the next older page.
  const older = el('button', {
    onclick: async () => {
      $('message').textContent = '';
      try {
        last = await api('GET', `audit?limit=${PAGE}&before=${last[last.length - 1].id}`);
        list.add(last.map(row));
        older.hidden = last.length < PAGE;
      } catch (e) {
        $('message').textContent = e.message;
      }
    },
  }, 'Older');
  older.hidden = last.length < PAGE;
  return [list, el('p', {}, older)];
}

$('login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  token = $('login-token').value.trim();
  $('login-token').value = '';
  sessionStorage.setItem('skeep-token', token);
  start();
});
$('signout').addEventListener('click', () => signOut());
start();

'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const PROVIDER_NAMES = {
  captchagate: 'CaptchaGate',
  turnstile: 'Turnstile',
  hcaptcha: 'hCaptcha',
  recaptcha: 'reCAPTCHA',
  friendly: 'Friendly Captcha',
  altcha: 'ALTCHA'
};

const state = {
  user: null,
  view: 'overview',
  authMode: 'login',
  providers: null,
  widget: null,
  billing: null,
  toastTimer: null
};

function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[ch]));
}

function fmtNum(value) {
  return Number(value || 0).toLocaleString('en-US');
}

function fmtDate(sec) {
  if (!sec) return '—';
  return new Date(sec * 1000).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function fmtDateTime(sec) {
  if (!sec) return 'Never';
  return new Date(sec * 1000).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function monthResetLabel() {
  const now = new Date();
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
  return next.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

function fmtProvider(id) {
  return PROVIDER_NAMES[id] || id;
}

async function api(path, options = {}) {
  const init = {
    method: options.method || 'GET',
    credentials: 'same-origin',
    headers: {}
  };
  if (options.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(options.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (err) {
    const error = new Error('Network error — check your connection and try again.');
    error.status = 0;
    throw error;
  }
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = null;
  }
  if (!res.ok) {
    const error = new Error((data && data.message) || `Request failed (HTTP ${res.status})`);
    error.code = data && data.error;
    error.status = res.status;
    throw error;
  }
  return data;
}

function toast(message, kind = '') {
  const el = $('#toast');
  el.textContent = message;
  el.className = 'toast' + (kind ? ' ' + kind : '');
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    el.className = 'toast hidden';
  }, 4200);
}

function handleError(err) {
  if (err && err.status === 401) {
    state.user = null;
    showAuth();
  }
  toast((err && err.message) || 'Something went wrong.', 'error');
}

function openModalNode(node) {
  const content = $('#modal-content');
  content.replaceChildren();
  while (node.firstChild) content.appendChild(node.firstChild);
  $('#modal-backdrop').classList.remove('hidden');
  const focusable = content.querySelector('input, button');
  if (focusable) focusable.focus();
}

function closeModal() {
  $('#modal-backdrop').classList.add('hidden');
  $('#modal-content').replaceChildren();
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      throw new Error('clipboard unavailable');
    }
  } catch (err) {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
    } catch (copyErr) {
      /* ignore */
    }
    document.body.removeChild(area);
  }
  toast('Copied to clipboard.', 'success');
}

function setAuthMode(mode) {
  state.authMode = mode;
  $$('.auth-tab').forEach((tab) => tab.classList.toggle('active', tab.dataset.authMode === mode));
  $('#auth-title').textContent = mode === 'signup' ? 'Create your account' : 'Welcome back';
  $('#auth-sub').textContent = mode === 'signup'
    ? 'Start free with 1,000 verifications per month. No credit card required.'
    : 'Sign in to manage your API keys, providers and usage.';
  $('#auth-submit').textContent = mode === 'signup' ? 'Create account' : 'Sign in';
  $('#auth-password').autocomplete = mode === 'signup' ? 'new-password' : 'current-password';
  $('#auth-pass-hint').textContent = mode === 'signup' ? 'Use at least 8 characters.' : '';

  const alt = $('#auth-alt');
  alt.replaceChildren();
  const toggle = document.createElement('button');
  toggle.type = 'button';
  toggle.textContent = mode === 'signup'
    ? 'Already have an account? Sign in'
    : 'New to CaptchaGate? Create an account';
  toggle.addEventListener('click', () => setAuthMode(mode === 'signup' ? 'login' : 'signup'));
  alt.appendChild(toggle);

  if (!$('#auth-view').classList.contains('hidden')) {
    history.replaceState(null, '', mode === 'signup' ? '/signup' : '/login');
  }
}

function showAuth() {
  $('#app-view').classList.add('hidden');
  $('#auth-view').classList.remove('hidden');
  $('#app-tabs').hidden = true;
  $('#app-user').hidden = true;
  const wantsSignup = window.location.pathname === '/signup';
  setAuthMode(wantsSignup ? 'signup' : 'login');
}

function enterApp() {
  $('#auth-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  $('#app-tabs').hidden = false;
  $('#app-user').hidden = false;
  $('#user-email').textContent = state.user.email;
  $('#plan-badge').textContent = state.user.planName + ' plan';
  history.replaceState(null, '', '/dashboard');
  switchView('overview');
}

async function switchView(view) {
  state.view = view;
  $$('.view').forEach((el) => el.classList.toggle('hidden', el.id !== 'view-' + view));
  $$('.tab').forEach((tab) => tab.classList.toggle('active', tab.dataset.view === view));
  $('#app-tabs').classList.remove('open');
  try {
    if (view === 'overview') await loadOverview();
    else if (view === 'keys') await loadKeys();
    else if (view === 'providers') await loadProviders();
    else if (view === 'console') await loadConsole();
    else if (view === 'billing') await loadBilling();
  } catch (err) {
    handleError(err);
  }
}

async function loadOverview() {
  const data = await api('/api/overview');
  state.user = data.user;
  $('#plan-badge').textContent = data.user.planName + ' plan';
  $('#stat-usage').textContent = `${fmtNum(data.usage.month)} / ${fmtNum(data.usage.quota)}`;
  $('#stat-usage-sub').textContent = `${data.usage.percent}% used · ${fmtNum(data.usage.remaining)} left · resets ${monthResetLabel()}`;
  $('#usage-bar').style.width = Math.min(100, data.usage.percent) + '%';

  if (data.stats30.successRate === null) {
    $('#stat-success').textContent = '—';
    $('#stat-success-sub').textContent = 'No verifications yet';
  } else {
    $('#stat-success').textContent = data.stats30.successRate + '%';
    $('#stat-success-sub').textContent = `${fmtNum(data.stats30.success)} of ${fmtNum(data.stats30.total)} passed`;
  }
  $('#stat-latency').textContent = data.stats30.total ? data.stats30.avgLatencyMs + ' ms' : '—';
  $('#stat-keys').textContent = fmtNum(data.activeKeys);
  $('#stat-keys-sub').textContent = `${data.user.maxKeys} max on ${data.user.planName}`;

  renderChart(data.daily);
  renderRecent(data.recent);
}

function renderChart(daily) {
  const chart = $('#chart');
  const labels = $('#chart-labels');
  chart.replaceChildren();
  labels.replaceChildren();
  const max = Math.max(1, ...daily.map((day) => day.total));
  daily.forEach((day, index) => {
    const bar = document.createElement('div');
    bar.className = 'chart-bar';
    const fill = document.createElement('span');
    fill.style.height = (day.total ? Math.max(3, Math.round((day.total / max) * 100)) : 2) + '%';
    fill.title = `${day.date}: ${fmtNum(day.total)} verifications, ${fmtNum(day.success)} passed`;
    bar.appendChild(fill);
    chart.appendChild(bar);

    const label = document.createElement('span');
    label.textContent = index % 2 === 0 || index === daily.length - 1 ? day.date.slice(5) : '';
    labels.appendChild(label);
  });
}

function renderRecent(recent) {
  const tbody = $('#recent-rows');
  tbody.replaceChildren();
  if (!recent.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'muted';
    td.textContent = 'No verifications yet. Try the console or make your first API call.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  recent.forEach((row) => {
    const tr = document.createElement('tr');
    const cells = [
      { text: fmtDateTime(row.createdAt), className: 'mono' },
      { text: fmtProvider(row.provider) },
      { html: row.success ? '<span class="badge badge-green">Passed</span>' : '<span class="badge badge-red">Failed</span>' },
      { text: row.latencyMs + ' ms' },
      { text: row.source === 'api' ? 'API' : 'Console' },
      { html: row.errorCode ? `<span class="mono">${esc(row.errorCode)}</span>` : '—' }
    ];
    cells.forEach((cell) => {
      const td = document.createElement('td');
      if (cell.className) td.className = cell.className;
      if (cell.html) td.innerHTML = cell.html;
      else td.textContent = cell.text;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
}

/* ------------------------------- API keys -------------------------------- */

async function loadKeys() {
  const data = await api('/api/keys');
  renderKeys(data.keys);
}

function renderKeys(keys) {
  const tbody = $('#keys-rows');
  tbody.replaceChildren();
  if (!keys.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'muted';
    td.textContent = 'No API keys yet. Create one to start verifying.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  keys.forEach((key) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${esc(key.name)}</td>
      <td class="mono">${esc(key.prefix)}</td>
      <td>${fmtDate(key.createdAt)}</td>
      <td>${key.lastUsedAt ? fmtDateTime(key.lastUsedAt) : 'Never'}</td>
      <td>${key.revoked ? '<span class="badge badge-slate">Revoked</span>' : '<span class="badge badge-green">Active</span>'}</td>
      <td>${key.revoked ? '' : `<button class="btn btn-danger btn-sm" type="button" data-revoke-key="${key.id}">Revoke</button>`}</td>`;
    tbody.appendChild(tr);
  });
}

function openCreateKeyModal() {
  const node = document.createElement('div');
  const title = document.createElement('h2');
  title.textContent = 'Create API key';
  const sub = document.createElement('p');
  sub.textContent = 'Give the key a name so you can recognize where it is used.';
  const field = document.createElement('div');
  field.className = 'field mt-4';
  const label = document.createElement('label');
  label.setAttribute('for', 'new-key-name');
  label.textContent = 'Key name';
  const input = document.createElement('input');
  input.className = 'input';
  input.id = 'new-key-name';
  input.maxLength = 60;
  input.placeholder = 'Production server';
  field.append(label, input);

  const actions = document.createElement('div');
  actions.className = 'modal-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'btn btn-ghost';
  cancel.textContent = 'Cancel';
  cancel.addEventListener('click', closeModal);
  const create = document.createElement('button');
  create.type = 'button';
  create.className = 'btn btn-primary';
  create.textContent = 'Create key';
  create.addEventListener('click', async () => {
    create.disabled = true;
    try {
      const data = await api('/api/keys', { method: 'POST', body: { name: input.value.trim() } });
      closeModal();
      showKeyModal(data.key, 'API key created');
      await loadKeys();
    } catch (err) {
      handleError(err);
    } finally {
      create.disabled = false;
    }
  });
  actions.append(cancel, create);
  node.append(title, sub, field, actions);
  openModalNode(node);
}

function showKeyModal(keyData, titleText) {
  const node = document.createElement('div');
  const title = document.createElement('h2');
  title.textContent = titleText;
  const sub = document.createElement('p');
  sub.textContent = 'Copy this API key now. For security it is shown only once — store it in your server environment variables.';

  const reveal = document.createElement('div');
  reveal.className = 'key-reveal';
  const input = document.createElement('input');
  input.className = 'input mono';
  input.readOnly = true;
  input.value = keyData.key;
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'btn btn-outline btn-sm';
  copy.textContent = 'Copy';
  copy.addEventListener('click', () => copyText(keyData.key));
  reveal.append(input, copy);

  const code = document.createElement('div');
  code.className = 'code-block mt-4';
  const pre = document.createElement('pre');
  pre.textContent = [
    'curl https://captchagate.fly.dev/v1/verify \\',
    `  -H "Authorization: Bearer ${keyData.key}" \\`,
    '  -H "Content-Type: application/json" \\',
    '  -d \'{"provider":"captchagate","token":"<token>"}\''
  ].join('\n');
  code.appendChild(pre);

  const actions = document.createElement('div');
  actions.className = 'modal-actions';
  const done = document.createElement('button');
  done.type = 'button';
  done.className = 'btn btn-primary';
  done.textContent = "I've saved it";
  done.addEventListener('click', closeModal);
  actions.appendChild(done);

  node.append(title, sub, reveal, code, actions);
  openModalNode(node);
  input.focus();
  input.select();
}

/* ------------------------------- providers ------------------------------- */

async function loadProviders() {
  const data = await api('/api/providers');
  state.providers = data.providers;
  state.widget = data.widget;
  $('#widget-site-key').value = data.widget.siteKey;
  $('#widget-origins').value = (data.widget.allowedOrigins || []).join(', ');
  updateEmbedSnippet();
  renderProviders(data.providers);
}

function updateEmbedSnippet() {
  if (!state.widget) return;
  const closeScript = '<' + '/script>';
  const snippet = [
    `<script src="${window.location.origin}/widget.js" defer>${closeScript}`,
    '',
    '<form method="POST" action="/submit">',
    `  <div class="captchagate" data-sitekey="${state.widget.siteKey}"></div>`,
    '  <button type="submit">Submit</button>',
    '</form>'
  ].join('\n');
  $('#widget-embed-pre').textContent = snippet;
}

function renderProviders(providers) {
  const list = $('#provider-list');
  list.replaceChildren();
  providers.filter((provider) => provider.kind === 'external').forEach((provider) => {
    const row = document.createElement('div');
    row.className = 'provider-row';
    row.dataset.provider = provider.id;
    const badge = provider.configured
      ? '<span class="badge badge-green">Configured</span>'
      : '<span class="badge badge-slate">Not configured</span>';
    const keyLink = provider.keyUrl
      ? ` · <a href="${esc(provider.keyUrl)}" target="_blank" rel="noopener noreferrer">Get ${esc(provider.secretLabel || 'secret')}</a>`
      : '';
    let extraFields = '';
    let fieldsClass = 'provider-fields single';
    if (provider.id === 'friendly') {
      extraFields = `<div class="field"><label>Site key (optional)</label><input class="input" data-site-key value="${esc(provider.siteKey || '')}" placeholder="FC…"></div>`;
    } else if (provider.id === 'recaptcha') {
      fieldsClass = 'provider-fields recaptcha';
      const minScore = provider.options && provider.options.min_score !== undefined ? provider.options.min_score : '';
      const expectedAction = provider.options && provider.options.expected_action ? provider.options.expected_action : '';
      extraFields = `
        <div class="field"><label>Min score (optional)</label><input class="input" data-min-score type="number" min="0" max="1" step="0.1" value="${esc(minScore)}" placeholder="0.5"></div>
        <div class="field"><label>Expected action (optional)</label><input class="input" data-expected-action value="${esc(expectedAction)}" placeholder="login"></div>`;
    }
    const placeholder = provider.secretHint ? `${esc(provider.secretHint)} (saved)` : 'Paste your secret';
    row.innerHTML = `
      <div class="provider-row-head">
        <div>
          <h3>${esc(provider.name)} ${badge}</h3>
          <p>${esc(provider.description)}${keyLink}</p>
        </div>
        ${provider.configured ? `<button class="btn btn-ghost btn-sm" type="button" data-remove-provider="${provider.id}">Remove</button>` : ''}
      </div>
      <div class="${fieldsClass}">
        <div class="field">
          <label>${esc(provider.secretLabel || 'Secret')}</label>
          <input class="input" type="password" data-secret autocomplete="off" placeholder="${placeholder}">
        </div>
        ${extraFields}
        <button class="btn btn-outline" type="button" data-save-provider="${provider.id}">Save</button>
      </div>
      <p class="hint">${provider.configured ? 'A secret is saved. Paste a new value to replace it.' : 'No secret saved yet. You can also pass a secret per request.'}</p>`;
    list.appendChild(row);
  });
}

async function saveProvider(providerId) {
  const row = document.querySelector(`.provider-row[data-provider="${providerId}"]`);
  if (!row) return;
  const secretInput = row.querySelector('[data-secret]');
  const secret = secretInput.value.trim();
  if (!secret) {
    toast('Enter the secret key first.', 'error');
    secretInput.focus();
    return;
  }
  const body = { secret };
  const siteKey = row.querySelector('[data-site-key]');
  if (siteKey) body.siteKey = siteKey.value.trim();
  const minScore = row.querySelector('[data-min-score]');
  if (minScore && minScore.value !== '') body.minScore = Number(minScore.value);
  const expectedAction = row.querySelector('[data-expected-action]');
  if (expectedAction) body.expectedAction = expectedAction.value.trim();

  const button = row.querySelector('[data-save-provider]');
  button.disabled = true;
  try {
    await api('/api/providers/' + encodeURIComponent(providerId), { method: 'PUT', body });
    toast(fmtProvider(providerId) + ' secret saved.', 'success');
    await loadProviders();
  } catch (err) {
    handleError(err);
  } finally {
    button.disabled = false;
  }
}

async function removeProvider(providerId) {
  if (!window.confirm(`Remove the saved ${fmtProvider(providerId)} secret?`)) return;
  try {
    await api('/api/providers/' + encodeURIComponent(providerId), { method: 'DELETE' });
    toast('Secret removed.', 'success');
    await loadProviders();
  } catch (err) {
    handleError(err);
  }
}

async function saveWidgetSettings() {
  const raw = $('#widget-origins').value.trim();
  const allowedOrigins = raw ? raw.split(/[\s,]+/).filter(Boolean) : [];
  const button = $('#save-widget-settings');
  button.disabled = true;
  try {
    const data = await api('/api/widget/settings', { method: 'PUT', body: { allowedOrigins } });
    state.widget = data.widget;
    $('#widget-origins').value = data.widget.allowedOrigins.join(', ');
    toast('Widget settings saved.', 'success');
  } catch (err) {
    handleError(err);
  } finally {
    button.disabled = false;
  }
}

/* -------------------------------- console -------------------------------- */

async function loadConsole() {
  const data = await api('/api/providers');
  state.providers = data.providers;
  state.widget = data.widget;
  const select = $('#console-provider');
  const previous = select.value;
  select.replaceChildren();
  data.providers.forEach((provider) => {
    const option = document.createElement('option');
    option.value = provider.id;
    option.textContent = provider.name + (provider.configured || provider.kind === 'builtin' ? '' : ' — not configured');
    select.appendChild(option);
  });
  if (previous) select.value = previous;
  $('#console-widget-wrap').classList.add('hidden');
  $('#console-widget').removeAttribute('src');
  updateConsoleFields();
}

function updateConsoleFields() {
  const provider = $('#console-provider').value;
  $('#console-recaptcha-opts').classList.toggle('hidden', provider !== 'recaptcha');
  const widgetWrap = $('#console-widget-wrap');
  const token = $('#console-token');
  if (provider === 'captchagate') {
    widgetWrap.classList.remove('hidden');
    const frame = $('#console-widget');
    frame.src = `/widget/frame?site_key=${encodeURIComponent(state.widget.siteKey)}&origin=${encodeURIComponent(window.location.origin)}`;
    token.value = '';
    token.placeholder = 'The token fills in automatically after you solve the challenge above.';
  } else {
    widgetWrap.classList.add('hidden');
    $('#console-widget').removeAttribute('src');
    token.placeholder = 'Paste the token from the provider widget';
  }
}

async function runConsole() {
  const provider = $('#console-provider').value;
  const token = $('#console-token').value.trim();
  const output = $('#console-output');
  if (!token) {
    toast('Add a token first.', 'error');
    $('#console-token').focus();
    return;
  }
  const body = { provider, token };
  if (provider === 'recaptcha') {
    const minScore = $('#console-min-score').value;
    if (minScore !== '') body.min_score = Number(minScore);
    const action = $('#console-action').value.trim();
    if (action) body.expected_action = action;
  }
  const button = $('#console-run');
  button.disabled = true;
  output.textContent = 'Running verification…';
  try {
    const data = await api('/api/console/verify', { method: 'POST', body });
    output.textContent = JSON.stringify(data, null, 2);
    if (data.success) {
      toast('Token verified successfully.', 'success');
    } else {
      toast('Token rejected — see the response for details.', 'error');
    }
  } catch (err) {
    output.textContent = JSON.stringify({ error: err.code || 'request_failed', message: err.message, status: err.status }, null, 2);
    handleError(err);
  } finally {
    button.disabled = false;
  }
}

/* -------------------------------- billing -------------------------------- */

async function loadBilling() {
  const data = await api('/api/billing');
  const overview = await api('/api/overview');
  state.billing = data;
  state.user = overview.user;
  const stripeReady = Boolean(data.billingEnabled);
  const currentPlan = state.user.plan;
  $('#billing-plan-badge').textContent = state.user.planName + ' plan';

  const current = $('#billing-current');
  current.replaceChildren();
  const info = document.createElement('div');
  info.className = 'stat-grid';
  info.innerHTML = `
    <div class="stat"><div class="stat-label">Plan</div><div class="stat-value">${esc(state.user.planName)}</div><div class="stat-sub">${fmtNum(state.user.quota)} verifications / month</div></div>
    <div class="stat"><div class="stat-label">Used this month</div><div class="stat-value">${fmtNum(overview.usage.month)}</div><div class="stat-sub">${fmtNum(overview.usage.remaining)} remaining</div></div>
    <div class="stat"><div class="stat-label">Rate limit</div><div class="stat-value">${fmtNum(state.user.rpm)}</div><div class="stat-sub">requests / minute</div></div>
    <div class="stat"><div class="stat-label">Billing status</div><div class="stat-value" style="font-size:1.05rem">${stripeReady ? 'Billing live' : 'Not configured'}</div><div class="stat-sub">${stripeReady ? 'Stripe Checkout enabled' : 'Set Stripe secrets to enable upgrades'}</div></div>`;
  current.appendChild(info);

  $('#billing-note').textContent = stripeReady ? 'Secure checkout via Stripe.' : 'Stripe is not configured on this deployment.';
  const plans = $('#billing-plans');
  plans.replaceChildren();
  data.plans.forEach((plan) => {
    const isCurrent = plan.id === currentPlan;
    const card = document.createElement('div');
    card.className = 'plan' + (isCurrent ? ' featured' : '');
    const name = document.createElement('div');
    name.className = 'plan-name';
    name.textContent = plan.name;
    const price = document.createElement('div');
    price.className = 'plan-price';
    price.innerHTML = `$${plan.priceMonthly} <span>/ month</span>`;
    const tagline = document.createElement('div');
    tagline.className = 'plan-tagline';
    tagline.textContent = plan.tagline || '';
    const list = document.createElement('ul');
    [
      `${fmtNum(plan.quota)} verifications / month`,
      `${fmtNum(plan.rpm)} requests / minute`,
      `${plan.maxKeys} active API keys`,
      'All six providers + built-in widget'
    ].forEach((feature) => {
      const li = document.createElement('li');
      li.textContent = feature;
      list.appendChild(li);
    });
    const button = document.createElement('button');
    button.type = 'button';
    button.className = isCurrent ? 'btn btn-outline' : 'btn btn-primary';
    if (isCurrent) {
      button.textContent = 'Current plan';
      button.disabled = true;
    } else if (plan.priceMonthly === 0) {
      button.textContent = 'Free plan';
      button.disabled = true;
    } else if (!stripeReady || !data.pricesConfigured || data.pricesConfigured[plan.id] === false) {
      button.textContent = 'Upgrade — billing not configured';
      button.disabled = true;
    } else {
      button.textContent = `Upgrade to ${plan.name}`;
      button.addEventListener('click', () => startCheckout(plan.id));
    }
    card.append(name, price, tagline, list, button);
    plans.appendChild(card);
  });
}

async function startCheckout(planId) {
  try {
    const data = await api('/api/billing/checkout', { method: 'POST', body: { plan: planId } });
    if (data.url) {
      window.location.href = data.url;
    } else {
      toast('Checkout is not available right now.', 'error');
    }
  } catch (err) {
    handleError(err);
  }
}

/* ------------------------------- app wiring ------------------------------ */

function bindEvents() {
  $$('.auth-tab').forEach((tab) => {
    tab.addEventListener('click', () => setAuthMode(tab.dataset.authMode));
  });

  $('#auth-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const email = $('#auth-email').value.trim();
    const password = $('#auth-password').value;
    if (!email || password.length < 8) {
      toast('Enter a valid email and a password with at least 8 characters.', 'error');
      return;
    }
    const submit = $('#auth-submit');
    submit.disabled = true;
    try {
      const path = state.authMode === 'signup' ? '/api/auth/signup' : '/api/auth/login';
      const data = await api(path, { method: 'POST', body: { email, password } });
      state.user = data.user;
      if (data.firstApiKey) {
        enterApp();
        showKeyModal(data.firstApiKey, 'Your account is ready');
      } else {
        enterApp();
        toast(`Welcome back, ${data.user.email}.`, 'success');
      }
    } catch (err) {
      handleError(err);
    } finally {
      submit.disabled = false;
    }
  });

  $('#logout-btn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch (err) {
      /* ignore */
    }
    state.user = null;
    showAuth();
    toast('Signed out.', 'success');
  });

  $$('.tab').forEach((tab) => {
    tab.addEventListener('click', () => switchView(tab.dataset.view));
  });

  $('#app-menu').addEventListener('click', () => {
    $('#app-tabs').classList.toggle('open');
  });

  $('#create-key-btn').addEventListener('click', openCreateKeyModal);
  $('#keys-rows').addEventListener('click', async (event) => {
    const button = event.target.closest('[data-revoke-key]');
    if (!button) return;
    if (!window.confirm('Revoke this API key? Requests using it will start failing immediately.')) return;
    button.disabled = true;
    try {
      await api('/api/keys/' + encodeURIComponent(button.getAttribute('data-revoke-key')), { method: 'DELETE' });
      toast('API key revoked.', 'success');
      await loadKeys();
    } catch (err) {
      handleError(err);
    }
  });

  $('#provider-list').addEventListener('click', (event) => {
    const save = event.target.closest('[data-save-provider]');
    if (save) {
      saveProvider(save.getAttribute('data-save-provider'));
      return;
    }
    const remove = event.target.closest('[data-remove-provider]');
    if (remove) removeProvider(remove.getAttribute('data-remove-provider'));
  });

  $('#copy-site-key').addEventListener('click', () => copyText($('#widget-site-key').value));
  $('#save-widget-settings').addEventListener('click', saveWidgetSettings);

  $('#console-provider').addEventListener('change', updateConsoleFields);
  $('#console-run').addEventListener('click', runConsole);

  $('#modal-backdrop').addEventListener('click', (event) => {
    if (event.target === $('#modal-backdrop')) closeModal();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeModal();
  });

  document.addEventListener('click', (event) => {
    const copyBtn = event.target.closest('[data-copy-target]');
    if (!copyBtn) return;
    const target = document.querySelector(copyBtn.getAttribute('data-copy-target'));
    if (target) copyText(target.textContent || '');
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || data.source !== 'captchagate') return;
    if (data.type === 'verified' && state.view === 'console') {
      $('#console-token').value = data.token;
      toast('Challenge solved — token captured.', 'success');
    }
  });
}

async function init() {
  bindEvents();
  try {
    const data = await api('/api/auth/me');
    state.user = data.user;
    enterApp();
  } catch (err) {
    showAuth();
  }
}

init();

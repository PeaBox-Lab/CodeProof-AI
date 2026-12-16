'use strict';

const $ = selector => document.querySelector(selector);
const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));

const state = {
  meta: null,
  i18n: null,
  locale: 'en',
  runs: [],
  bundles: [],
  projects: null,
  aggregate: null,
  selectedProjects: new Set(),
  projectsTouched: false,
  report: null,
  advice: null,
  insights: null,
  insightsOpen: false,
  selected: null,
  profile: 'quality',
  page: 0,
  findings: [],
  cache: new Map(),
  compareTouched: false,
  terminal: null,
  folder: { path: null, parent: null },
  previewTimer: null,
  lastFocus: null,
};

const PAGE_KEYS = {
  overview: ['page.overview.title', 'page.overview.desc'],
  projects: ['page.projects.title', 'page.projects.desc'],
  history: ['page.history.title', 'page.history.desc'],
  tools: ['page.tools.title', 'page.tools.desc'],
  policy: ['page.policy.title', 'page.policy.desc'],
  guides: ['page.guides.title', 'page.guides.desc'],
};
const STATUS_KEYS = {
  running: 'status.running',
  complete: 'status.complete',
  error: 'status.error',
  unavailable: 'status.unavailable',
  interrupted: 'status.interrupted',
  passed: 'status.passed',
  failed: 'status.failed',
};
const NEXT_PRIORITY = {
  block: 'next.block',
  score: 'next.score',
  setup: 'next.setup',
  review: 'next.review',
};

function t(key, fallback, values = {}) {
  const catalog = state.i18n?.catalog?.[state.locale]
    || state.i18n?.catalog?.[state.i18n?.default]
    || {};
  let text = catalog[key] ?? fallback ?? key;
  for (const [name, value] of Object.entries(values)) {
    text = text.split(`{${name}}`).join(String(value));
  }
  return text;
}
const tr = (key, fallback, values) => escapeHTML(t(key, fallback, values));

function cleanPath(value) {
  return String(value ?? '').replace(/[\r\n]+/g, ' ').trim() || '.';
}
function posixQuote(value) {
  return `'${cleanPath(value).replace(/'/g, "'\\''")}'`;
}
function windowsQuote(value) {
  return `"${cleanPath(value).replace(/"/g, '\\"')}"`;
}
function fullCommand(command) {
  const target = state.meta?.target || '.';
  const platform = state.meta?.platform || '';
  const cd = platform.startsWith('win')
    ? `cd /d ${windowsQuote(target)}`
    : `cd ${posixQuote(target)}`;
  return `${cd} && ${command}`;
}
function commandDetail(actionIndex, commandIndex) {
  const action = state.advice?.actions?.[actionIndex];
  if (!action) return null;
  const spec = action.command_details?.[commandIndex];
  if (spec) return spec;
  const command = action.commands?.[commandIndex];
  return command ? {
    command,
    argv: [],
    full_command: fullCommand(command),
    execution: false,
    network: false,
    install: false,
  } : null;
}
function commandWarnings(spec) {
  const flags = [];
  if (spec.execution) flags.push(['terminal.execution', 'May execute repository or package code']);
  if (spec.network) flags.push(['terminal.network', 'May use the network']);
  if (spec.install) flags.push(['terminal.install', 'May install packages']);
  return flags.map(([key, label]) => `<span class="badge warn ds-pill ds-pill--warn">${tr(key, label)}</span>`).join('');
}

const date = value => {
  const stamp = new Date(value);
  if (Number.isNaN(stamp.getTime())) return String(value ?? '');
  return new Intl.DateTimeFormat(state.locale || undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  }).format(stamp);
};
const badge = value => {
  const key = STATUS_KEYS[value] || value;
  const variant = ['passed', 'complete'].includes(value)
    ? 'ds-pill--pass'
    : ['failed', 'error', 'interrupted', 'block'].includes(value)
      ? 'ds-pill--fail'
      : value === 'running' || value === 'score'
        ? 'ds-pill--warn'
        : value === 'setup'
          ? 'ds-pill--info'
          : 'ds-pill--neutral';
  return `<span class="badge ds-pill ${variant} ${escapeHTML(value)}">${tr(key, value)}</span>`;
};

function error(message) {
  $('#error').textContent = message;
  $('#error').hidden = !message;
}
function guard(fn) {
  return async (...args) => {
    try { await fn(...args); } catch (exc) { error(exc.message); }
  };
}
async function api(path, options = {}) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw Error(data.error || t('error.request', 'Request failed. Please try again.'));
  return data;
}

function repoError(message) {
  $('#repo-error').textContent = message || '';
  $('#repo-error').hidden = !message;
  if (message) $('#repo-success').hidden = true;
}
function repoSuccess(message) {
  $('#repo-success').textContent = message;
  $('#repo-success').hidden = false;
  repoError('');
}
function syncRepository() {
  const button = $('#repo-switch');
  if (!button || !state.meta) return;
  $('#repo-name').textContent = state.meta.project;
  button.title = state.meta.target || '';
  const roots = state.meta.repository_roots || [];
  $('#repo-root-hint').textContent = t('repo.allowed', 'Allowed roots: {roots}', {roots: roots.join(' · ')});
}
function repoHeaders() {
  return {'Content-Type': 'application/json', 'X-CodeProof-Token': state.meta?.token || ''};
}
function previewRows(kind, data) {
  const rows = [[t('repo.previewName', 'Repository'), data.name || '—']];
  if (kind === 'github') {
    rows.push([t('repo.previewLocation', 'Clone destination'), data.destination || '—']);
    rows.push([t('repo.previewBranch', 'Branch'), data.branch || t('repo.defaultBranch', 'Default branch')]);
    rows.push([t('repo.previewCloneUrl', 'Clone URL'), data.clone_url || '—']);
    rows.push([t('repo.previewNetwork', 'Network'), t('repo.requiresNetwork', 'Required for this clone')]);
  } else {
    rows.push([t('repo.previewLocation', 'Location'), data.path || '—']);
    if (data.git?.branch) rows.push([t('repo.previewBranch', 'Branch'), data.git.branch]);
    if (data.git?.commit) rows.push([t('repo.previewCommit', 'Commit'), data.git.commit]);
    const policy = data.policy || {};
    rows.push([t('repo.previewPolicy', 'Policy'), `${policy.fail_under ?? '—'}% · ${(policy.enabled_checks || []).length} ${t('repo.checks', 'checks')}`]);
    rows.push([t('repo.previewRequired', 'Required'), (policy.required_tools || []).join(', ') || t('repo.none', 'none')]);
    rows.push([t('repo.previewFiles', 'Python files'), `${data.files?.source ?? 0} ${t('repo.source', 'source')} · ${data.files?.tests ?? 0} ${t('repo.tests', 'tests')}${data.files?.truncated ? '+' : ''}`]);
    rows.push([t('repo.previewPolicyFile', 'Policy file'), data.policy_file ? t('repo.customPolicy', 'Custom') : t('repo.defaultPolicy', 'Defaults')]);
  }
  return rows.map(([label, value]) => `<div><dt>${escapeHTML(label)}</dt><dd>${escapeHTML(value)}</dd></div>`).join('');
}
async function showPreview(kind, payload) {
  const panel = $('#repo-preview');
  panel.hidden = false;
  $('#repo-preview-kind').textContent = kind === 'github'
    ? t('repo.githubTitle', 'GitHub repository')
    : t('repo.localTitle', 'Local folder');
  $('#repo-preview-body').innerHTML = `<p class="muted">${tr('repo.previewLoading', 'Reading repository metadata…')}</p>`;
  try {
    const data = await api('/api/repository/preview', {
      method: 'POST', headers: repoHeaders(), body: JSON.stringify({kind, ...payload}),
    });
    $('#repo-preview-body').innerHTML = previewRows(kind, data);
  } catch (exc) {
    $('#repo-preview-body').innerHTML = `<p class="error">${escapeHTML(exc.message)}</p>`;
  }
}
function clearPreview() {
  $('#repo-preview').hidden = true;
  $('#repo-preview-body').innerHTML = '';
}
function schedulePreview(kind, payload) {
  clearTimeout(state.previewTimer);
  state.previewTimer = setTimeout(() => showPreview(kind, payload), 250);
}
function folderError(message) {
  $('#folder-error').textContent = message || '';
  $('#folder-error').hidden = !message;
}
async function loadFolderList(path) {
  folderError('');
  $('#folder-list').innerHTML = `<p class="muted">${tr('folder.loading', 'Loading folders…')}</p>`;
  try {
    const data = await api('/api/repository/browse', {
      method: 'POST', headers: repoHeaders(), body: JSON.stringify({path}),
    });
    state.folder = data;
    $('#folder-path').textContent = data.path;
    $('#folder-path').title = data.path;
    $('#folder-up').disabled = !data.parent;
    $('#folder-up').dataset.path = data.parent || '';
    $('#folder-list').innerHTML = data.children.length
      ? data.children.map(child => `<button type="button" class="folder-item" data-path="${escapeHTML(child.path)}"><span aria-hidden="true">▸</span> ${escapeHTML(child.name)}</button>`).join('')
      : `<p class="muted">${tr('folder.empty', 'No subfolders here. Select this folder.')}</p>`;
    document.querySelectorAll('.folder-item').forEach(button => {
      button.onclick = () => guard(() => loadFolderList(button.dataset.path))();
    });
  } catch (exc) {
    folderError(exc.message);
    $('#folder-list').innerHTML = '';
  }
}
function openFolderBrowser(opener) {
  $('#folder-native').hidden = !(state.meta?.desktop && window.pywebview?.api?.choose_folder);
  folderError('');
  openModal('folder-dialog', opener);
  return loadFolderList(state.meta?.target);
}
function selectFolder() {
  const path = state.folder?.path;
  if (!path) return;
  $('#repo-path').value = path;
  $('#folder-dialog').close();
  repoError('');
  showPreview('local', {path});
}
function openRepoDialog(opener) {
  if (!state.meta) return;
  repoError('');
  $('#repo-success').hidden = true;
  $('#repo-path').value = state.meta.target || '';
  $('#repo-url').value = '';
  $('#repo-network').checked = false;
  $('#repo-clone').disabled = true;
  syncRepository();
  openModal('repo-dialog', opener);
  showPreview('local', {path: state.meta.target});
}
async function switchRepository(button, endpoint, payload, successKey, afterSuccess = null) {
  const label = button.textContent;
  repoError('');
  $('#repo-success').hidden = true;
  button.disabled = true;
  button.textContent = t('repo.working', 'Working…');
  clearTimeout(state.previewTimer);
  try {
    await api(endpoint, {
      method: 'POST',
      headers: repoHeaders(),
      body: JSON.stringify(payload),
    });
    state.meta = await api('/api/workspace');
    state.cache.clear();
    state.selected = null;
    state.compareTouched = false;
    applyI18n(false);
    syncRepository();
    renderTools();
    await refresh();
    repoSuccess(t(successKey, 'Repository updated.'));
    if (afterSuccess) afterSuccess();
  } catch (exc) {
    repoError(exc.message);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

function navigate() {
  const hash = location.hash.slice(1);
  const page = hash in PAGE_KEYS ? hash : 'overview';
  for (const id of Object.keys(PAGE_KEYS)) $(`#page-${id}`).hidden = id !== page;
  document.querySelectorAll('[data-page]').forEach(link => {
    link.classList.toggle('active', link.dataset.page === page);
    if (link.dataset.page === page) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  $('#page-title').textContent = t(PAGE_KEYS[page][0], page);
  $('#page-description').textContent = t(PAGE_KEYS[page][1], '');
  $('#breadcrumb').textContent = page === 'overview' ? t('nav.overview', 'Overview') : t(PAGE_KEYS[page][0], page);
}
async function getReport(id) {
  if (!state.cache.has(id)) {
    const cap = Math.max(1, Number(state.meta?.retention) || 50);
    if (state.cache.size >= cap) state.cache.delete(state.cache.keys().next().value);
    state.cache.set(id, await api(`/api/runs/${id}`));
  }
  return state.cache.get(id);
}
async function refresh() {
  const main = $('#main');
  const previous = state.selected;
  main?.setAttribute('aria-busy', 'true');
  try {
    state.runs = await api('/api/runs');
    const running = state.runs.some(run => run.status === 'running');
    const runningRun = state.runs.find(run => run.status === 'running');
    const progressEl = $('#activity-progress');
    if (progressEl) {
      progressEl.textContent = runningRun?.progress?.length
        ? runningRun.progress.map(entry => entry.name).join(' · ')
        : '';
    }
    $('#activity').hidden = !running;
    $('#new-scan').disabled = running;
    $('#hero-scan').disabled = running;
    const runningHint = running ? t('activity.running', 'A scan is running. Results will appear here automatically.') : '';
    $('#new-scan').title = runningHint;
    $('#hero-scan').title = runningHint;
    $('#run-count').textContent = state.runs.length;
    let selected = state.runs.find(run => run.id === state.selected);
    if (!selected) {
      selected = state.runs.find(run => run.status === 'complete');
      state.selected = selected?.id || null;
    }
    state.report = selected?.status === 'complete' ? await getReport(selected.id) : null;
    state.advice = selected?.status === 'complete'
      ? await api(`/api/advice?run=${encodeURIComponent(selected.id)}`)
      : null;
    if (previous !== state.selected) {
      state.insights = null;
      state.insightsOpen = false;
    }
    renderOverview();
    renderNextActions();
    renderInsights();
    renderHistory();
    await loadProjects();
    await loadAggregate();
    await loadBundles();
  } finally {
    main?.setAttribute('aria-busy', 'false');
  }
}

function renderOverview() {
  const report = state.report;
  const count = report ? report.results.filter(check => check.status === 'passed').length : 0;
  const findings = report ? report.results.flatMap(check => check.findings.map(finding => ({...finding, tool: check.name}))) : [];
  state.findings = findings;
  $('#snapshot-label').textContent = report
    ? t('summary.updated', 'Updated {value}', {value: date(report.generated_at)})
    : t('summary.ready', 'Ready when you are');
  const required = report?.results.filter(check => check.required).length || 0;
  const values = [
    [
      t('metric.score', 'Confidence score'),
      report ? `${report.score}<small> / 100</small>` : '—',
      report ? t('summary.grade', 'Grade {grade} · threshold {threshold}', {grade: report.grade, threshold: report.fail_under}) : t('metric.scoreHint', 'Weighted checks, transparent evidence'),
      '◉',
    ],
    [
      t('metric.checks', 'Checks passed'),
      report ? `${count}<small> / ${report.results.length}</small>` : '—',
      report ? t('summary.requiredChecks', '{count} required policy checks', {count: required}) : t('metric.checksHint', 'Your results will appear here'),
      '✓',
    ],
    [
      t('metric.findings', 'Findings'),
      report ? String(findings.length) : '—',
      report ? t('summary.acrossTools', 'Across normalized tool output') : t('metric.findingsHint', 'Searchable, file-level evidence'),
      '◇',
    ],
    [
      t('metric.policy', 'Policy result'),
      report ? `<span class="${report.policy_passed ? 'good' : 'bad'}">${tr(report.policy_passed ? 'status.passed' : 'status.failed', report.policy_passed ? 'passed' : 'failed')}</span>` : '—',
      report ? t('summary.scoreGates', 'Score and required tool gates') : t('metric.policyHint', 'A clear release signal'),
      '⚑',
    ],
  ];
  $('#page-overview').classList.toggle('has-report', Boolean(report));
  $('#metrics').innerHTML = values.map(([label, value, foot, icon], index) => `<div class="metric ds-stat${index === 0 || index === 3 ? ' ds-stat--verdict' : ''}"><div class="metric-top"><span>${escapeHTML(label)}</span><span class="metric-icon" aria-hidden="true">${icon}</span></div><div class="metric-value">${value}</div><div class="metric-foot">${escapeHTML(foot)}</div></div>`).join('');
  renderTrend();
  $('#tool-preview').innerHTML = state.meta.tools.filter(tool => ['ruff', 'mypy', 'pytest'].includes(tool.id)).map(tool => `<div class="tool-row"><span class="tool-letter">${escapeHTML(tool.id[0].toUpperCase())}</span><strong>${escapeHTML(tool.id)}</strong><span class="tool-status ${tool.available ? 'good' : 'warn'}">${tr(tool.available ? 'tool.available' : 'tool.notInstalled', tool.available ? '● Available' : '○ Not installed')}</span></div>`).join('');
  const profile = state.meta.profiles[state.runs.find(run => run.id === state.selected)?.profile]?.label || 'Scan';
  $('#results-description').textContent = report ? `${profile} · ${date(report.generated_at)}` : t('summary.startScan', 'Run a scan to start building your verification history.');
  $('#exports').innerHTML = report ? ['json', 'html', 'markdown', 'sarif'].map(format => `<a href="/api/runs/${state.selected}/${format}">${format.toUpperCase()} ↓</a>`).join('') : '';
  $('#check-results').innerHTML = report
    ? report.results.map((check, index) => `<div class="check-row"><span class="check-name">${escapeHTML(check.name)}</span>${badge(check.status)}<span class="check-summary">${escapeHTML(check.summary)}</span><span class="check-required">${tr(check.required ? 'check.required' : 'check.optional', check.required ? 'Required' : 'Optional')} · ${Number(check.duration_seconds || 0).toFixed(2)}s</span><button class="evidence-button" data-evidence="${index}">${tr('check.evidence', 'Evidence ↗')}</button></div>`).join('')
    : `<div class="empty ds-empty-state"><strong>${tr('findings.firstScan', 'Your first scan is a fresh start.')}</strong>${tr('findings.firstScanHint', 'Choose a preset to check this repository and create a report.')}<div><button type="button" class="ds-btn ds-btn--primary" data-empty-scan>${tr('action.newScan', 'New scan')}</button></div></div>`;
  const savedTool = $('#finding-tool').value;
  $('#finding-tool').innerHTML = `<option value="">${tr('findings.allTools', 'All tools')}</option>` + [...new Set(findings.map(finding => finding.tool))].map(tool => `<option>${escapeHTML(tool)}</option>`).join('');
  if ([...$('#finding-tool').options].some(option => option.value === savedTool)) $('#finding-tool').value = savedTool;
  $('#finding-count').textContent = `${findings.length} ${t('summary.findingsCount', 'findings')}`;
  renderFindings();
  document.querySelectorAll('[data-evidence]').forEach(button => button.onclick = () => showEvidence(Number(button.dataset.evidence)));
  document.querySelectorAll('[data-empty-scan]').forEach(button => button.onclick = () => openScan());
}

function renderNextActions() {
  const root = $('#next-actions');
  $('#next-count').textContent = `${state.advice?.actions?.length || 0} ${t('next.actionsCount', 'actions')}`;
  if (!state.report || !state.advice) {
    root.innerHTML = `<div class="empty ds-empty-state"><strong>${tr('next.noReport', 'Run or select a completed scan to see next actions.')}</strong><div><button type="button" class="ds-btn ds-btn--primary" data-empty-scan>${tr('action.newScan', 'New scan')}</button></div></div>`;
    document.querySelectorAll('[data-empty-scan]').forEach(button => button.onclick = () => openScan());
    return;
  }
  const actions = state.advice.actions || [];
  if (!actions.length) {
    root.innerHTML = `<div class="empty ds-empty-state">${tr('next.none', 'No blocking action found. Review the report with your team.')}</div>`;
    return;
  }
  const desktop = Boolean(state.meta?.desktop);
  root.innerHTML = `<p class="next-headline">${escapeHTML(state.advice.headline)}</p><p class="muted">${escapeHTML(state.advice.note)}</p>` + (desktop ? `<p class="muted">${tr('terminal.windowNote', 'Open terminal shows the command in a new window. Copy it and press Enter to run it.')}</p>` : '') + actions.map((action, index) => {
    const key = NEXT_PRIORITY[action.priority] || 'next.review';
    const evidence = action.evidence.length
      ? `<ul>${action.evidence.map(item => `<li>${escapeHTML(item)}</li>`).join('')}</ul>`
      : '';
    const details = (action.command_details || []).map((_, commandIndex) => commandDetail(index, commandIndex)).filter(Boolean);
    const commands = details.length
      ? `<div><strong>${tr('next.try', 'Try')}</strong><p class="next-command-label">${tr('next.commandLabel', 'Full command (runs in the repository root)')}</p>${details.map((spec, commandIndex) => {
        const text = spec.full_command || fullCommand(spec.command);
        const flags = commandWarnings(spec);
        return `<div class="command"><code>${escapeHTML(text)}</code><div class="command-actions"><button class="secondary small" data-next-copy="${index}:${commandIndex}">${tr('copy', 'Copy')}</button><button class="primary small" data-next-run="${index}:${commandIndex}">${tr('next.runHere', 'Try here')}</button>${desktop ? `<button class="secondary small" data-next-terminal="${index}:${commandIndex}">${tr('next.openTerminal', 'Open terminal')}</button>` : ''}</div></div>${flags ? `<div class="command-warnings">${flags}</div>` : ''}`;
      }).join('')}</div>`
      : '';
    const priorityClass = action.priority === 'block' ? 'ds-pill--fail' : action.priority === 'score' ? 'ds-pill--warn' : action.priority === 'setup' ? 'ds-pill--info' : 'ds-pill--neutral';
    return `<article class="next-card"><div class="next-card-head"><span class="next-rank" aria-hidden="true">${index + 1}</span><strong>${escapeHTML(action.title)}</strong><span class="badge ds-pill ${priorityClass} ${escapeHTML(action.priority)}">${tr(key, action.priority)}</span></div><p><strong>${tr('next.why', 'Why it matters')}:</strong> ${escapeHTML(action.why)}</p>${evidence}<p class="muted"><strong>${tr('next.impact', 'Expected effect')}:</strong> ${escapeHTML(action.impact)}</p>${commands}</article>`;
  }).join('');
  document.querySelectorAll('[data-next-copy]').forEach(button => button.onclick = guard(async () => {
    const [actionIndex, commandIndex] = button.dataset.nextCopy.split(':').map(Number);
    const spec = commandDetail(actionIndex, commandIndex);
    const text = spec ? (spec.full_command || fullCommand(spec.command)) : '';
    if (!text || !navigator.clipboard) {
      button.textContent = t('copy.manual', 'Select text to copy');
      return;
    }
    await navigator.clipboard.writeText(text);
    button.textContent = t('copied', 'Copied ✓');
  }));
  document.querySelectorAll('[data-next-run]').forEach(button => button.onclick = () => {
    const [actionIndex, commandIndex] = button.dataset.nextRun.split(':').map(Number);
    openCommandDialog(actionIndex, commandIndex, 'here', button);
  });
  document.querySelectorAll('[data-next-terminal]').forEach(button => button.onclick = guard(async () => {
    const [actionIndex, commandIndex] = button.dataset.nextTerminal.split(':').map(Number);
    const bridge = window.pywebview?.api;
    if (!bridge?.open_terminal) {
      button.textContent = t('terminal.desktopOnly', 'Open terminal is available in the desktop launch.');
      return;
    }
    const result = await bridge.open_terminal(state.selected, actionIndex, commandIndex);
    if (result?.error) error(result.error);
    else button.textContent = t('copied', 'Copied ✓');
  }));
}

function openCommandDialog(actionIndex, commandIndex, mode, opener) {
  const spec = commandDetail(actionIndex, commandIndex);
  if (!spec) return;
  state.terminal = { run: state.selected, action: actionIndex, command: commandIndex, mode };
  $('#terminal-command').textContent = spec.full_command || fullCommand(spec.command);
  $('#terminal-warnings').innerHTML = commandWarnings(spec) || `<span class="muted">${tr('terminal.noWarnings', 'No extra permissions needed.')}</span>`;
  $('#terminal-output').textContent = '';
  $('#terminal-confirm').checked = false;
  $('#terminal-run').disabled = true;
  $('#terminal-run').textContent = t('terminal.run', 'Run command here');
  openModal('terminal-dialog', opener);
}

function renderInsights() {
  const button = $('#insights-toggle');
  const panel = $('#insights-panel');
  const root = $('#insights-content');
  button.onclick = guard(async () => {
    if (!state.selected || !state.report) return;
    if (!state.insights) {
      state.insights = await api(`/api/insights?run=${encodeURIComponent(state.selected)}`);
    }
    state.insightsOpen = !state.insightsOpen;
    renderInsights();
  });
  if (!state.report || !state.selected) {
    button.hidden = true;
    panel.hidden = true;
    return;
  }
  button.hidden = false;
  button.textContent = t(state.insightsOpen ? 'insights.hide' : 'insights.show', state.insightsOpen ? 'Hide fix guidance' : 'Show fix guidance');
  button.setAttribute('aria-expanded', String(state.insightsOpen));
  panel.hidden = !state.insightsOpen;
  if (!state.insightsOpen) return;
  if (!state.insights) {
    root.innerHTML = `<p class="muted">${tr('insights.loading', 'Generating local guidance…')}</p>`;
    return;
  }
  const items = state.insights.insights || [];
  if (!items.length) {
    root.innerHTML = `<div class="empty ds-empty-state">${tr('insights.none', 'No findings need guidance in this report.')}</div>`;
    return;
  }
  root.innerHTML = `<p class="muted">${escapeHTML(state.insights.note)}</p>` + items.map((item, index) => {
    const steps = `<ol>${item.steps.map(step => `<li>${escapeHTML(step)}</li>`).join('')}</ol>`;
    const citations = item.citations.length
      ? `<ul>${item.citations.map(citation => `<li>${escapeHTML(citation)}</li>`).join('')}</ul>`
      : '';
    const draft = item.fix_draft
      ? `<details><summary><strong>${tr('insights.draft', 'Reviewable diff draft')}</strong> · ${escapeHTML(item.fix_draft.path)}:${item.fix_draft.line}</summary><pre class="insight-diff" tabindex="0" aria-label="${tr('aria.diffDraft', 'Reviewable diff draft')}">${escapeHTML(item.fix_draft.diff)}</pre><div class="insight-copy"><button class="secondary small" data-insight-copy="${index}">${tr('insights.copyDiff', 'Copy diff')}</button><span class="muted">${tr('insights.applyWarning', 'CodeProof does not apply changes.')}</span></div></details>`
      : `<p class="muted">${tr('insights.noDraft', 'No automatic draft for this finding. Follow the steps and review the evidence.')}</p>`;
    const severityClass = ['error', 'high', 'critical'].includes(item.severity) ? 'ds-pill--fail' : item.severity === 'warning' || item.severity === 'medium' ? 'ds-pill--warn' : 'ds-pill--info';
    const fixable = item.fix_draft?.kind === 'remove_unused_import' || item.fix_draft?.kind === 'sort_imports' || item.fix_draft?.kind === 'ruff_safe_fix';
    const applyZone = fixable
      ? `<div class="fix-apply" data-fix-zone="${index}" hidden><label class="consent"><input type="checkbox" data-fix-consent="${index}"><span>${tr('fix.confirm', 'I understand this writes files in this repository and records a fix receipt.')}</span></label><button type="button" class="primary small" data-fix-run="${index}" disabled>${tr('fix.applyNow', 'Apply fix')}</button><span class="muted" data-fix-status="${index}" role="status" aria-live="polite"></span></div><button type="button" class="secondary small" data-fix-apply="${index}">${tr('fix.apply', 'Apply this fix')}</button>`
      : '';
    return `<article class="insight-card"><div class="next-card-head"><span class="next-rank" aria-hidden="true">${index + 1}</span><strong>${escapeHTML(item.title)}</strong><span class="badge ds-pill ${severityClass} ${escapeHTML(item.severity)}">${escapeHTML(item.severity)}</span></div><p><strong>${tr('insights.steps', 'Suggested steps')}:</strong></p>${steps}<p><strong>${tr('insights.citations', 'Evidence cited')}:</strong></p>${citations}${draft}${applyZone}</article>`;
  }).join('');
  document.querySelectorAll('[data-insight-copy]').forEach(button => button.onclick = guard(async () => {
    const index = Number(button.dataset.insightCopy);
    const diff = state.insights.insights[index]?.fix_draft?.diff;
    if (!diff || !navigator.clipboard) {
      button.textContent = t('copy.manual', 'Select text to copy');
      return;
    }
    await navigator.clipboard.writeText(diff);
    button.textContent = t('copied', 'Copied ✓');
  }));
  document.querySelectorAll('[data-fix-apply]').forEach(button => button.onclick = () => {
    const zone = document.querySelector(`[data-fix-zone="${button.dataset.fixApply}"]`);
    if (zone) {
      zone.hidden = false;
      button.hidden = true;
    }
  });
  document.querySelectorAll('[data-fix-consent]').forEach(box => box.onchange = () => {
    const runButton = document.querySelector(`[data-fix-run="${box.dataset.fixConsent}"]`);
    if (runButton) runButton.disabled = !box.checked;
  });
  document.querySelectorAll('[data-fix-run]').forEach(button => button.onclick = guard(async () => {
    const status = document.querySelector(`[data-fix-status="${button.dataset.fixRun}"]`);
    const draft = state.insights?.insights?.[Number(button.dataset.fixRun)]?.fix_draft;
    button.disabled = true;
    const result = await api('/api/fix', {
      method: 'POST', headers: repoHeaders(),
      body: JSON.stringify({
        run: state.selected, consent: true, allow_dirty: false,
        path: draft?.path || null, line: draft?.line || null, bound_name: draft?.bound_name ?? null,
      }),
    });
    if (status) {
      status.textContent = result.success
        ? t('fix.done', 'Fix applied and verified. Rescan to refresh findings.')
        : t('fix.failed', 'Fix could not be verified; see .codeproof/fix-receipt.json.');
    }
  }));
}

function renderTrend() {
  const runs = state.runs.filter(run => run.status === 'complete').slice(0, 12).reverse();
  if (!runs.length) {
    $('#trend').innerHTML = `<div class="empty ds-empty-state"><strong>${tr('trend.empty', 'Your progress, made visible.')}</strong>${tr('trend.emptyHint', 'Completed scans will build your quality trend.')}</div>`;
    return;
  }
  const points = runs.map((run, index) => [runs.length === 1 ? 250 : 20 + index * 460 / (runs.length - 1), 100 - run.score * 0.8]);
  const line = points.map(point => point.join(',')).join(' ');
  const aria = tr('trend.aria', 'Confidence score trend for {count} completed scans', {count: runs.length});
  $('#trend').innerHTML = `<svg viewBox="0 0 500 120" role="img" aria-label="${aria}"><path class="chart-grid" d="M10 20H490 M10 60H490 M10 100H490"/><polygon class="chart-area" points="${points[0][0]},105 ${line} ${points.at(-1)[0]},105"/><polyline class="chart-line" points="${line}"/>${points.map((point, index) => `<circle class="chart-dot" cx="${point[0]}" cy="${point[1]}" r="4"><title>${escapeHTML(date(runs[index].created))}: ${runs[index].score}/100</title></circle>`).join('')}</svg><div class="trend-labels"><span>${escapeHTML(date(runs[0].created))}</span><span>${tr('trend.latest', 'Latest {score}/100', {score: runs.at(-1).score})}</span></div>`;
}

function renderFindings() {
  const query = $('#finding-search').value.toLowerCase();
  const tool = $('#finding-tool').value;
  const severity = $('#finding-severity').value;
  const filtered = state.findings.filter(finding => (!tool || finding.tool === tool) && (!severity || finding.level === severity) && `${finding.message} ${finding.rule} ${finding.path} ${finding.tool}`.toLowerCase().includes(query));
  const maxPage = Math.max(0, Math.ceil(filtered.length / 25) - 1);
  state.page = Math.min(state.page, maxPage);
  const slice = filtered.slice(state.page * 25, (state.page + 1) * 25);
  $('#findings').innerHTML = slice.length
    ? `<div class="table-wrap" tabindex="0" role="region" aria-label="${tr('aria.resultsTable', 'Results table')}"><table class="ds-table"><caption class="visually-hidden">${tr('aria.resultsTable', 'Results table')}</caption><thead><tr><th>${tr('table.severity', 'SEVERITY')}</th><th>${tr('table.finding', 'FINDING / LOCATION')}</th><th>${tr('table.tool', 'TOOL')}</th></tr></thead><tbody>${slice.map(finding => `<tr><td data-label="${tr('table.severity', 'SEVERITY')}"><span class="severity ${['error', 'high', 'critical', 'low', 'info'].includes(finding.level) ? finding.level : ''}">${escapeHTML(finding.level)}</span></td><td class="finding-message" data-label="${tr('table.finding', 'FINDING / LOCATION')}"><strong>${escapeHTML(finding.message)}</strong><small>${escapeHTML(finding.rule || t('findings.finding', 'Finding'))} · ${escapeHTML(finding.path || t('findings.noLocation', 'No location'))}${finding.line ? ':' + finding.line : ''}</small></td><td data-label="${tr('table.tool', 'TOOL')}">${escapeHTML(finding.tool)}</td></tr>`).join('')}</tbody></table></div>`
    : `<div class="empty ds-empty-state"><strong>${tr(state.report ? 'summary.noMatching' : 'findings.firstScan', state.report ? 'No matching findings.' : 'Your first scan is a fresh start.')}</strong>${tr(state.report ? 'findings.noneHint' : 'summary.startScan', state.report ? 'Some tools provide raw output only. Open check evidence for full diagnostics.' : 'Run a scan to start building your verification history.')}</div>`;
  const clearButton = $('#findings-clear-filters');
  if (clearButton) clearButton.hidden = !(query || tool || severity);
  $('#finding-summary').textContent = t('findings.range', '{from}–{to} of {total} findings', {
    from: filtered.length ? state.page * 25 + 1 : 0,
    to: Math.min((state.page + 1) * 25, filtered.length),
    total: filtered.length,
  });
  $('#prev').disabled = state.page === 0;
  $('#next').disabled = state.page >= maxPage;
}

function showEvidence(index) {
  const check = state.report.results[index];
  $('#evidence-title').textContent = `${check.name} ${t('dialog.evidence', 'Check evidence')}`;
  const required = t(check.required ? 'check.required' : 'check.optional', check.required ? 'Required' : 'Optional');
  $('#evidence').innerHTML = `${badge(check.status)}<p>${escapeHTML(check.summary)}</p><p class="muted">${tr('evidence.weight', 'Weight {value}', {value: check.weight})} · ${escapeHTML(required)}</p>${check.findings.length ? `<h3>${tr('evidence.normalized', 'Normalized findings')}</h3><ul>${check.findings.map(finding => `<li><strong>${escapeHTML(finding.rule || finding.level)}</strong> · ${escapeHTML(finding.path || t('findings.noLocation', 'No location'))}<p>${escapeHTML(finding.message)}</p></li>`).join('')}</ul>` : ''}${check.command.length ? `<h3>${tr('evidence.command', 'Command arguments')}</h3><pre tabindex="0" aria-label="${tr('aria.checkCommand', 'Command arguments')}">${escapeHTML(JSON.stringify(check.command, null, 2))}</pre>` : ''}${check.raw_output ? `<h3>${tr('evidence.raw', 'Raw tool output')}</h3><pre tabindex="0" aria-label="${tr('aria.rawOutput', 'Raw tool output')}">${escapeHTML(check.raw_output)}</pre>` : ''}<h3>${tr('dialog.evidence', 'Check evidence')}</h3><pre tabindex="0" aria-label="${tr('aria.checkEvidence', 'Check evidence data')}">${escapeHTML(JSON.stringify(check.evidence, null, 2))}</pre>`;
  openModal('evidence-dialog');
}

function renderHistory() {
  $('#history').innerHTML = state.runs.length
    ? `<div class="table-wrap" tabindex="0" role="region" aria-label="${tr('history.tableAria', 'Scan history table')}"><table class="ds-table"><caption class="visually-hidden">${tr('history.tableAria', 'Scan history table')}</caption><thead><tr><th>${tr('table.run', 'RUN')}</th><th>${tr('table.preset', 'PRESET')}</th><th>${tr('table.status', 'STATUS')}</th><th>${tr('table.score', 'SCORE')}</th><th>${tr('table.policy', 'POLICY')}</th><th></th></tr></thead><tbody>${state.runs.map(run => `<tr><td data-label="${tr('table.run', 'RUN')}"><strong>${escapeHTML(date(run.created))}</strong><br><small>${run.id.slice(0, 8)}</small>${run.error ? `<p class="bad">${escapeHTML(run.error)}</p>` : ''}</td><td data-label="${tr('table.preset', 'PRESET')}">${escapeHTML(state.meta.profiles[run.profile]?.label || run.profile)}</td><td data-label="${tr('table.status', 'STATUS')}">${badge(run.status)}</td><td data-label="${tr('table.score', 'SCORE')}">${run.score ?? '—'}</td><td data-label="${tr('table.policy', 'POLICY')}">${run.policy_passed === null ? '—' : badge(run.policy_passed ? 'passed' : 'failed')}</td><td>${run.status === 'complete' ? `<button class="evidence-button" data-run="${run.id}">${tr('action.openReport', 'Open report ↗')}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
    : `<div class="empty ds-empty-state"><strong>${tr('trend.empty', 'Your progress, made visible.')}</strong>${tr('summary.startScan', 'Run a scan to start building your verification history.')}</div>`;
  document.querySelectorAll('[data-run]').forEach(button => button.onclick = guard(async () => {
    state.selected = button.dataset.run;
    await refresh();
    location.hash = 'overview';
  }));
  const complete = state.runs.filter(run => run.status === 'complete');
  for (const id of ['baseline', 'current']) {
    const old = $(`#${id}`).value;
    $(`#${id}`).innerHTML = complete.map(run => `<option value="${run.id}">${escapeHTML(date(run.created))} · ${run.score}/100 · ${run.id.slice(0, 6)}</option>`).join('');
    if (state.compareTouched && complete.some(run => run.id === old)) $(`#${id}`).value = old;
    else $(`#${id}`).value = complete[id === 'baseline' ? Math.min(1, complete.length - 1) : 0]?.id || '';
  }
  $('#compare').disabled = complete.length < 2;
}

function bundleRow(item) {
  const name = String(item.name || '');
  const verified = item.verified === true;
  const report = item.report || {};
  const artifacts = Array.isArray(item.artifacts) ? item.artifacts.length : 0;
  const statusKey = verified ? 'bundle.verified' : 'bundle.unverified';
  const statusLabel = verified ? 'Checksum verified' : 'Checksum failed';
  const encoded = encodeURIComponent(name);
  const safeName = escapeHTML(name);
  return `<div class="bundle-row"><div class="bundle-row-main"><strong>${safeName}</strong> <span class="badge ds-pill ${verified ? 'ds-pill--pass passed' : 'ds-pill--fail error'}">${tr(statusKey, statusLabel)}</span><p>${escapeHTML(item.description || item.error || item.source || '')}</p><p class="bundle-code">${escapeHTML(item.bundle_sha256 || '—')}</p><p>${tr('bundle.artifactCount', '{count} file(s)', {count: artifacts})} · ${escapeHTML(report.project || '—')} · ${escapeHTML(String(report.score ?? '—'))}/100</p></div><div class="bundle-row-actions"><button class="secondary small" type="button" data-bundle-inspect="${safeName}">${tr('bundle.inspect', 'Inspect')}</button> <button class="secondary small" type="button" data-bundle-verify="${safeName}">${tr('bundle.verify', 'Verify')}</button>${verified ? `<a class="text-link" href="/api/bundles/${encoded}/download" download="codeproof-bundle-${encoded}.json">${tr('bundle.download', 'Download JSON ↓')}</a>` : ''}</div></div>`;
}

function renderBundles() {
  const selector = $('#bundle-run');
  if (selector) {
    const old = selector.value;
    const complete = state.runs.filter(run => run.status === 'complete');
    selector.innerHTML = complete.map(run => `<option value="${escapeHTML(run.id)}">${escapeHTML(date(run.created))} · ${run.score}/100 · ${escapeHTML(run.id.slice(0, 6))}</option>`).join('');
    if (complete.some(run => run.id === old)) selector.value = old;
  }
  const list = $('#bundle-list');
  if (!list) return;
  list.innerHTML = state.bundles.length
    ? state.bundles.map(bundleRow).join('')
    : `<div class="empty ds-empty-state">${tr('bundle.none', 'No bundles yet. Create one from a completed scan.')}</div>`;
  document.querySelectorAll('[data-bundle-inspect]').forEach(button => button.onclick = () => {
    const detail = $('#bundle-detail');
    detail.hidden = false;
    detail.innerHTML = `<p class="muted">${tr('bundle.loading', 'Reading bundle metadata…')}</p>`;
    guard(async () => {
      const data = await api(`/api/bundles/${encodeURIComponent(button.dataset.bundleInspect)}`);
      detail.innerHTML = `<h3>${tr('bundle.details', 'Bundle details')}</h3><pre tabindex="0" aria-label="${tr('aria.bundleMetadata', 'Bundle metadata')}">${escapeHTML(JSON.stringify(data, null, 2))}</pre>`;
      $('#bundle-status').textContent = '';
    })();
  });
  document.querySelectorAll('[data-bundle-verify]').forEach(button => button.onclick = () => {
    guard(async () => {
      const result = await api('/api/bundles/verify', {
        method: 'POST', headers: repoHeaders(),
        body: JSON.stringify({name: button.dataset.bundleVerify}),
      });
      $('#bundle-status').textContent = t('bundle.verifyOk', "Bundle '{name}' checksum verified.", {name: result.name});
      await loadBundles();
    })();
  });
}

async function loadBundles() {
  state.bundles = await api('/api/bundles');
  renderBundles();
}

async function loadProjects() {
  try {
    state.projects = await api('/api/projects');
  } catch (exc) {
    state.projects = {source: 'error', projects: [], error: exc.message};
  }
  renderProjects();
}

async function loadAggregate() {
  try {
    state.aggregate = await api('/api/aggregate');
  } catch (exc) {
    state.aggregate = {status: 'error', error: exc.message, report: null};
  }
  renderAggregate();
}

function updateAggregateControls() {
  const run = $('#aggregate-run');
  const projects = state.projects?.projects || [];
  if (!run) return;
  const selected = projects.filter(item => state.selectedProjects.has(item.name));
  const count = $('#project-selected-count');
  if (count) {
    count.textContent = projects.length
      ? t('projects.selected', '{count} selected', {count: selected.length})
      : '';
  }
  const hint = $('#aggregate-disabled-hint');
  if (!projects.length) {
    $('#aggregate-execution-label').hidden = true;
    $('#aggregate-network-label').hidden = true;
    run.disabled = true;
    if (hint) hint.textContent = t('aggregate.disabledHint', 'Select at least one project and grant any required consent to run.');
    return;
  }
  const needsExecution = selected.some(item => item.execution);
  const needsNetwork = selected.some(item => item.network);
  $('#aggregate-execution-label').hidden = !needsExecution;
  $('#aggregate-network-label').hidden = !needsNetwork;
  run.disabled = !selected.length || state.aggregate?.status === 'running'
    || (needsExecution && !$('#aggregate-execution').checked)
    || (needsNetwork && !$('#aggregate-network').checked);
  if (hint) {
    hint.textContent = run.disabled
      ? t('aggregate.disabledHint', 'Select at least one project and grant any required consent to run.')
      : '';
  }
}

function renderProjects() {
  const root = $('#project-list');
  if (!root) return;
  const status = $('#projects-status');
  if (!state.projects || state.projects.source === 'error') {
    status.textContent = state.projects?.error || '';
    root.innerHTML = '';
    updateAggregateControls();
    return;
  }
  const projects = state.projects.projects || [];
  const known = new Set(projects.map(item => item.name));
  if (!state.projectsTouched) state.selectedProjects = new Set(known);
  else state.selectedProjects = new Set([...state.selectedProjects].filter(name => known.has(name)));
  status.textContent = t('projects.source', 'Source: {source} · {count} project(s)', {
    source: state.projects.source,
    count: projects.length,
  });
  root.innerHTML = projects.length
    ? projects.map(item => {
      const name = String(item.name || '');
      const checked = state.selectedProjects.has(name) ? ' checked' : '';
      const flags = item.execution
        ? `<span class="badge warn ds-pill ds-pill--warn">${tr('projects.execution', 'Executes code')}</span>`
        : item.network
          ? `<span class="badge warn ds-pill ds-pill--warn">${tr('projects.network', 'Uses network')}</span>`
          : `<span class="badge passed ds-pill ds-pill--pass">${tr('projects.localOnly', 'Local checks only')}</span>`;
      return `<label class="project-row"><input type="checkbox" data-project="${escapeHTML(name)}"${checked}><span class="project-details"><strong>${escapeHTML(name)}</strong><p>${escapeHTML(item.path || '.')} · ${tr('projects.weight', 'weight {value}', {value: item.weight})}</p><p>${escapeHTML(item.policy_source || '—')}</p><span class="project-meta">${flags}</span></span></label>`;
    }).join('')
    : `<div class="empty ds-empty-state">${tr('projects.none', 'No projects found. Add .codeproof-workspace.yml or a project marker file.')}</div>`;
  document.querySelectorAll('[data-project]').forEach(input => input.onchange = () => {
    state.projectsTouched = true;
    if (input.checked) state.selectedProjects.add(input.dataset.project);
    else state.selectedProjects.delete(input.dataset.project);
    updateAggregateControls();
  });
  updateAggregateControls();
}

function renderAggregate() {
  const root = $('#aggregate-result');
  if (!root) return;
  const status = $('#aggregate-status');
  const job = state.aggregate;
  if (!job) {
    status.textContent = '';
    root.innerHTML = '';
    updateAggregateControls();
    return;
  }
  if (job.status === 'running') {
    status.textContent = t('aggregate.running', 'Aggregating {count} selected project(s)…', {count: state.selectedProjects.size});
    root.innerHTML = `<div class="empty ds-empty-state">${tr('aggregate.loading', 'Waiting for each project scan to finish. This panel refreshes automatically.')}</div>`;
    updateAggregateControls();
    return;
  }
  if (job.status === 'error') {
    status.textContent = job.error || t('aggregate.failed', 'Aggregation failed.');
    root.innerHTML = `<p class="error">${escapeHTML(job.error || status.textContent)}</p>`;
    updateAggregateControls();
    return;
  }
  if (job.status !== 'complete' || !job.report) {
    status.textContent = '';
    root.innerHTML = `<div class="empty ds-empty-state">${tr('aggregate.none', 'No workspace aggregation yet. Select projects and choose Aggregate.')}</div>`;
    updateAggregateControls();
    return;
  }
  const report = job.report;
  const counts = report.counts || {};
  status.textContent = t('aggregate.completed', 'Aggregated {date}', {date: date(report.generated_at)});
  const metrics = [
    ['aggregate.score', 'Score', `${report.score}/100 · ${report.grade || '—'}`],
    ['aggregate.projects', 'Projects', counts.projects ?? report.projects.length],
    ['aggregate.passed', 'Passed', counts.passed ?? '—'],
    ['aggregate.failedCount', 'Failed', counts.failed ?? '—'],
    ['aggregate.findings', 'Findings', counts.findings ?? '—'],
  ];
  root.innerHTML = `<div class="aggregate-summary">${metrics.map(([key, label, value]) => `<div><strong>${escapeHTML(String(value))}</strong><span>${tr(key, label)}</span></div>`).join('')}</div><p class="notice">${report.policy_passed ? tr('aggregate.policyPass', 'Every selected project passed its policy.') : tr('aggregate.policyFail', 'At least one project failed its policy or the aggregate threshold.')}</p><div>${(report.projects || []).map(item => `<div class="aggregate-project"><div class="aggregate-project-main"><strong>${escapeHTML(item.name)}</strong><p>${escapeHTML(item.path)} · ${escapeHTML(item.policy_source)} · ${tr('projects.weight', 'weight {value}', {value: item.weight})}</p></div><span class="badge ${item.policy_passed ? 'passed' : 'failed'}">${tr(item.policy_passed ? 'status.passed' : 'status.failed', item.policy_passed ? 'passed' : 'failed')}</span><strong>${escapeHTML(String(item.score))}/100</strong><span class="muted">${escapeHTML(String(item.findings ?? 0))} ${t('summary.findingsCount', 'findings')}</span></div>`).join('')}</div>${(report.limitations || []).length ? `<h3>${tr('aggregate.limits', 'Limits')}</h3><ul class="aggregate-limitations">${report.limitations.map(text => `<li>${escapeHTML(text)}</li>`).join('')}</ul>` : ''}<div class="bundle-actions"><a class="text-link" href="/api/aggregate/download?format=json" download="codeproof-workspace-report.json">${tr('aggregate.downloadJson', 'Download JSON ↓')}</a><a class="text-link" href="/api/aggregate/download?format=markdown" download="codeproof-workspace-report.md">${tr('aggregate.downloadMarkdown', 'Download Markdown ↓')}</a><a class="text-link" href="/api/aggregate/download?format=html" download="codeproof-workspace-report.html">${tr('aggregate.downloadHtml', 'Download HTML ↓')}</a><a class="text-link" href="/api/aggregate/download?format=sarif" download="codeproof-workspace-report.sarif">${tr('aggregate.downloadSarif', 'Download SARIF ↓')}</a></div><details><summary>${tr('aggregate.details', 'View bounded UI metadata')}</summary><pre tabindex="0" aria-label="${tr('aria.aggregateDetails', 'Aggregate report metadata')}">${escapeHTML(JSON.stringify(report, null, 2))}</pre></details>`;
  updateAggregateControls();
}

function renderPolicyFacts() {
  const cfg = state.meta.policy;
  $('#policy-yaml').textContent = state.meta.policy_yaml;
  $('#policy-facts').innerHTML = [
    [t('policy.minScore', 'Minimum score'), `${cfg.fail_under} / 100`],
    [t('policy.requiredTools', 'Required tools'), cfg.required_tools.join(', ') || t('policy.none', 'None')],
    [t('policy.severityGate', 'Severity gate'), cfg.severity_gate || t('policy.off', 'off')],
    [t('policy.cache', 'Result cache'), state.meta.cache?.enabled ? t('policy.results', '{count} result(s)', {count: state.meta.cache.entries}) : t('policy.off', 'off')],
    [t('policy.retention', 'History retention'), t('policy.runs', '{count} run(s)', {count: state.meta.retention})],
    [t('policy.timeout', 'Tool timeout'), t('policy.seconds', '{count} seconds', {count: cfg.timeout_seconds})],
    [t('policy.workers', 'Configured workers'), String(cfg.jobs)],
  ].map(([label, value]) => `<div class="policy-fact"><span>${escapeHTML(label)}</span><strong>${escapeHTML(value)}</strong></div>`).join('');
  const max = Number(state.meta.retention_max) || 500;
  const input = $('#retention-count');
  input.max = String(max);
  input.value = String(state.meta.retention);
  $('#retention-hint').textContent = t('policy.retentionHint', 'Keeps at most {count} run(s). Older runs are removed when the limit is lowered or a new scan starts.', {count: state.meta.retention});
  const suppressionsRoot = $('#policy-suppressions');
  if (suppressionsRoot) {
    const entries = cfg.suppressions || [];
    const meta = state.report?.suppressions;
    const today = new Date().toISOString().slice(0, 10);
    const rows = entries.map((entry, index) => {
      const ruleMeta = meta?.rules?.[index];
      const expired = ruleMeta ? Boolean(ruleMeta.expired) : Boolean(entry.expires && entry.expires < today);
      const scope = `${escapeHTML(entry.tool)} · ${escapeHTML(entry.rule || '*')} · ${escapeHTML(entry.path || '*')}`;
      const reason = entry.reason ? ` — ${escapeHTML(entry.reason)}` : '';
      const expiry = expired
        ? `<span class="badge warn ds-pill ds-pill--warn">${tr('policy.suppressionExpired', 'expired')}</span>`
        : escapeHTML(entry.expires || '');
      return `<div class="policy-fact"><span>${scope}${reason}</span><strong>${expiry}</strong></div>`;
    }).join('');
    suppressionsRoot.innerHTML = `<h3>${tr('policy.suppressionsTitle', 'Suppressions')}</h3>`
      + (rows || `<p class="muted">${tr('policy.suppressionsNone', 'No suppressions configured.')}</p>`)
      + (meta ? `<p class="muted">${escapeHTML(t('policy.suppressionsSummary', '{applied} applied · {expired} expired in the latest report', {applied: meta.applied, expired: meta.expired}))}</p>` : '');
  }
}

function renderTools() {
  const cfg = state.meta.policy;
  $('#tools-count').textContent = t('tools.count', '{count} integrated checks', {count: state.meta.tools.length});
  $('#tools').innerHTML = state.meta.tools.map(tool => `<article class="tool-card ds-card"><div class="tool-card-top"><span class="mini-icon" aria-hidden="true">${escapeHTML(tool.id[0].toUpperCase())}</span><h3>${escapeHTML(tool.id)}</h3>${badge(tool.available ? 'passed' : 'unavailable')}</div><strong>${escapeHTML(tool.label)}</strong><p>${escapeHTML(tool.description)}</p><code>${escapeHTML(tool.available ? t('tools.ready', 'Ready to use in a scan preset') : tool.install)}</code></article>`).join('');
  const commands = ['codeproof scan . --jobs 3', 'codeproof templates', 'codeproof policy --diff-template team', 'codeproof changed .', 'codeproof history . --format csv', 'codeproof verify-viewer report.html', 'codeproof scan . --cache', 'codeproof policy --json'];
  $('#commands').innerHTML = commands.map((command, index) => `<div class="command"><code>${escapeHTML(fullCommand(command))}</code><button class="secondary small" data-copy="${index}">${tr('copy', 'Copy')}</button></div>`).join('');
  document.querySelectorAll('[data-copy]').forEach(button => button.onclick = guard(async () => {
    if (!navigator.clipboard) { button.textContent = t('copy.manual', 'Select text to copy'); return; }
    await navigator.clipboard.writeText(fullCommand(commands[Number(button.dataset.copy)]));
    button.textContent = t('copied', 'Copied ✓');
  }));
  const quickstarts = ['codeproof quickstart . --preset balanced', 'codeproof templates', 'codeproof policy --template team', 'codeproof changed . --json', 'codeproof scan . --preset strict --format sarif'];
  $('#quickstart-commands').innerHTML = quickstarts.map((command, index) => `<div class="command"><code>${escapeHTML(fullCommand(command))}</code><button class="secondary small" data-quick="${index}">${tr('copy', 'Copy')}</button></div>`).join('');
  document.querySelectorAll('[data-quick]').forEach(button => button.onclick = guard(async () => {
    if (!navigator.clipboard) { button.textContent = t('copy.manual', 'Select text to copy'); return; }
    await navigator.clipboard.writeText(fullCommand(quickstarts[Number(button.dataset.quick)]));
    button.textContent = t('copied', 'Copied ✓');
  }));
  renderPolicyFacts();
  const guides = [
    ['guide.preCommit', 'quick'],
    ['guide.pr', 'quality'],
    ['guide.security', 'security'],
    ['guide.release', 'policy'],
  ];
  $('#guides').innerHTML = guides.map(([key, profile], index) => `<article class="guide-card ds-card"><span class="guide-number">0${index + 1}</span><h3>${tr(key + '.title')}</h3><p>${tr(key + '.desc')}</p><button class="text-link" data-guide="${profile}">${tr(key + '.action')} →</button></article>`).join('');
  document.querySelectorAll('[data-guide]').forEach(button => button.onclick = () => openScan(button.dataset.guide));
  $('#profiles').innerHTML = Object.entries(state.meta.profiles).map(([key, profile]) => `<label class="profile"><input type="radio" name="profile" value="${key}" ${key === state.profile ? 'checked' : ''}><strong>${escapeHTML(profile.label)}</strong><p>${escapeHTML(profile.description)}</p><span class="profile-tools">${(profile.tools || []).map(tool => `<span class="ds-pill ds-pill--neutral">${escapeHTML(tool)}</span>`).join('')}</span></label>`).join('');
  document.querySelectorAll('[name="profile"]').forEach(radio => radio.onchange = () => { state.profile = radio.value; updateScope(); });
  $('#threshold').value = cfg.fail_under;
  $('#jobs').innerHTML = Array.from({length: 8}, (_, index) => `<option>${index + 1}</option>`).join('');
  $('#jobs').value = String(cfg.jobs);
  updateScope();
}

function updateScope() {
  const profile = state.meta.profiles[state.profile];
  $('#scan-tools').innerHTML = profile.tools.length
    ? profile.tools.map(tool => `<span class="ds-pill ds-pill--neutral">${escapeHTML(tool)}</span>`).join('')
    : escapeHTML(t('scan.noChecks', 'No enabled checks'));
  $('#execution-label').hidden = !profile.execution;
  $('#network-label').hidden = !profile.network;
  // Consent choices intentionally survive profile switches; the server
  // still validates consent against the submitted profile.
}

function openModal(id, opener) {
  state.lastFocus = opener || document.activeElement;
  const dialog = document.getElementById(id);
  if (dialog && !dialog.open) dialog.showModal();
}
function openScan(profile = 'quality') {
  if (!state.meta) return;
  state.profile = profile;
  const radio = document.querySelector(`[name="profile"][value="${profile}"]`);
  if (radio) radio.checked = true;
  updateScope();
  $('#scan-error').hidden = true;
  openModal('scan-dialog', document.activeElement);
}

$('#new-scan').onclick = () => openScan();
$('#hero-scan').onclick = () => openScan();
$('#repo-switch').onclick = event => openRepoDialog(event.currentTarget);
$('#about').onclick = () => { location.hash = 'guides'; };
$('#shortcuts-button').onclick = () => openModal('shortcuts-dialog', $('#shortcuts-button'));
window.addEventListener('hashchange', navigate);
document.querySelectorAll('[data-close]').forEach(button => button.onclick = () => document.getElementById(button.dataset.close).close());
document.querySelectorAll('dialog').forEach(dialog => dialog.addEventListener('close', () => {
  const target = state.lastFocus;
  state.lastFocus = null;
  if (!target || !document.contains(target) || typeof target.focus !== 'function') return;
  // The opener may since have been hidden (e.g. the hero scan button once a
  // report exists); fall back to the always-visible New scan action.
  if (target.getClientRects().length) target.focus();
  else $('#new-scan')?.focus();
}));
for (const id of ['finding-search', 'finding-tool', 'finding-severity']) {
  $(`#${id}`).addEventListener(id === 'finding-search' ? 'input' : 'change', () => { state.page = 0; renderFindings(); });
}
$('#prev').onclick = () => { state.page--; renderFindings(); };
$('#next').onclick = () => { state.page++; renderFindings(); };
$('#findings-clear-filters').onclick = () => {
  $('#finding-search').value = '';
  $('#finding-tool').value = '';
  $('#finding-severity').value = '';
  state.page = 0;
  renderFindings();
  $('#finding-search').focus();
};
$('#compare-swap').onclick = () => {
  const baseline = $('#baseline');
  const current = $('#current');
  if (!baseline.value || !current.value) return;
  [baseline.value, current.value] = [current.value, baseline.value];
  state.compareTouched = true;
  if (!$('#compare').disabled && baseline.value !== current.value) $('#compare').click();
};

function selectHistoryTab(name) {
  const panels = {
    runs: 'history-panel-runs',
    changed: 'history-panel-changed',
    compare: 'history-panel-compare',
    bundles: 'bundle-panel',
  };
  document.querySelectorAll('[data-history-tab]').forEach(tab => {
    const active = tab.dataset.historyTab === name;
    tab.setAttribute('aria-selected', String(active));
    tab.classList.toggle('active', active);
    tab.tabIndex = active ? 0 : -1;
  });
  for (const [key, panelId] of Object.entries(panels)) {
    const panel = document.getElementById(panelId);
    if (panel) panel.hidden = key !== name;
  }
}
document.querySelectorAll('[data-history-tab]').forEach(tab => {
  tab.addEventListener('click', () => selectHistoryTab(tab.dataset.historyTab));
});
document.querySelector('[role="tablist"]')?.addEventListener('keydown', event => {
  if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
  const tabs = [...document.querySelectorAll('[data-history-tab]')];
  const index = tabs.findIndex(tab => tab.getAttribute('aria-selected') === 'true');
  if (index < 0) return;
  const nextTab = tabs[(index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
  selectHistoryTab(nextTab.dataset.historyTab);
  nextTab.focus();
  event.preventDefault();
});
$('#refresh').onclick = guard(refresh);
$('#projects-refresh').onclick = () => guard(async () => {
  await Promise.all([loadProjects(), loadAggregate()]);
})();
for (const id of ['aggregate-execution', 'aggregate-network', 'aggregate-cache']) {
  $(`#${id}`).onchange = updateAggregateControls;
}
$('#aggregate-run').onclick = () => {
  const button = $('#aggregate-run');
  const status = $('#aggregate-status');
  button.disabled = true;
  status.textContent = t('aggregate.starting', 'Starting workspace aggregation…');
  guard(async () => {
    try {
      const result = await api('/api/aggregate', {
        method: 'POST', headers: repoHeaders(),
        body: JSON.stringify({
          projects: [...state.selectedProjects],
          jobs: Number($('#aggregate-jobs').value),
          cache: $('#aggregate-cache').checked,
          allow_execution: $('#aggregate-execution').checked,
          allow_network: $('#aggregate-network').checked,
        }),
      });
      state.aggregate = {
        status: 'running', id: result.id, created: new Date().toISOString(),
        error: null, report: null, formats: [],
      };
      renderAggregate();
      await loadAggregate();
    } catch (exc) {
      status.textContent = exc.message;
      updateAggregateControls();
    }
  })();
};

$('#repo-network').addEventListener('change', event => {
  $('#repo-clone').disabled = !event.target.checked || !$('#repo-url').value.trim();
});
$('#repo-url').addEventListener('input', () => {
  $('#repo-clone').disabled = !$('#repo-network').checked || !$('#repo-url').value.trim();
  const value = $('#repo-url').value.trim();
  if (value) schedulePreview('github', {url: value});
  else clearPreview();
});
$('#repo-path').addEventListener('input', () => {
  const value = $('#repo-path').value.trim();
  if (value) schedulePreview('local', {path: value});
  else clearPreview();
});
$('#repo-local').onclick = event => switchRepository(
  event.currentTarget,
  '/api/repository/local',
  {path: $('#repo-path').value},
  'repo.localSuccess',
);
$('#repo-clone').onclick = event => switchRepository(
  event.currentTarget,
  '/api/repository/github',
  {url: $('#repo-url').value, allow_network: true},
  'repo.githubSuccess',
  () => openScan('quality'),
);
$('#repo-browse').onclick = event => guard(() => openFolderBrowser(event.currentTarget))();
$('#folder-up').onclick = () => guard(() => loadFolderList($('#folder-up').dataset.path))();
$('#folder-select').onclick = selectFolder;
$('#folder-native').onclick = guard(async () => {
  const bridge = window.pywebview?.api;
  if (!bridge?.choose_folder) return;
  const result = await bridge.choose_folder();
  if (result?.error) folderError(result.error);
  else if (result?.path) {
    $('#folder-dialog').close();
    $('#repo-path').value = result.path;
    repoError('');
    showPreview('local', {path: result.path});
  }
});

$('#terminal-confirm').addEventListener('change', event => {
  $('#terminal-run').disabled = !event.target.checked;
});
$('#terminal-copy').onclick = guard(async () => {
  const text = $('#terminal-command').textContent;
  if (!text || !navigator.clipboard) {
    $('#terminal-copy').textContent = t('copy.manual', 'Select text to copy');
    return;
  }
  await navigator.clipboard.writeText(text);
  $('#terminal-copy').textContent = t('copied', 'Copied ✓');
});
$('#terminal-run').onclick = guard(async () => {
  const context = state.terminal;
  if (!context || !state.meta) return;
  const button = $('#terminal-run');
  button.disabled = true;
  button.textContent = t('terminal.running', 'Running…');
  $('#terminal-output').textContent = '';
  try {
    const result = await api('/api/command', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-CodeProof-Token': state.meta.token},
      body: JSON.stringify({run: context.run, action: context.action, command: context.command}),
    });
    const parts = [result.stdout || '', result.stderr ? `\n--- stderr ---\n${result.stderr}` : ''];
    $('#terminal-output').textContent = parts.join('').trim()
      || t('terminal.noOutput', 'No output was produced.');
    const summary = t('terminal.exit', 'Exit code {code}', {code: result.exit_code});
    button.textContent = `${summary} · ${t(result.exit_code === 0 ? 'terminal.done' : 'terminal.failed', result.exit_code === 0 ? 'Command finished. Review the output above.' : 'Command failed. Review the output above.')}`;
  } finally {
    button.disabled = false;
  }
});

$('#scan-changed').onchange = event => {
  const stagedLabel = $('#scan-changed-staged-label');
  if (stagedLabel) stagedLabel.hidden = !event.target.checked;
  if (!event.target.checked) $('#scan-changed-staged').checked = false;
};

$('#scan-form').onsubmit = async event => {
  event.preventDefault();
  $('#submit-scan').disabled = true;
  $('#scan-error').hidden = true;
  try {
    const result = await api('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-CodeProof-Token': state.meta.token},
      body: JSON.stringify({
        profile: state.profile,
        fail_under: Number($('#threshold').value),
        jobs: Number($('#jobs').value),
        allow_execution: $('#allow-execution').checked,
        allow_network: $('#allow-network').checked,
        changed_only: $('#scan-changed').checked,
        changed_staged: $('#scan-changed-staged').checked,
      }),
    });
    state.selected = result.id;
    state.page = 0;
    $('#scan-dialog').close();
    location.hash = 'overview';
    error('');
    await refresh();
  } catch (exc) {
    $('#scan-error').textContent = exc.message;
    $('#scan-error').hidden = false;
  } finally {
    $('#submit-scan').disabled = false;
  }
};
for (const id of ['baseline', 'current']) $(`#${id}`).onchange = () => {
  state.compareTouched = true;
  $('#comparison').textContent = t('compare.updated', 'Choose Compare runs to update the comparison.');
};

const findingLine = entry => `${escapeHTML(entry.tool)} · ${escapeHTML(entry.rule || entry.level)} · ${escapeHTML(entry.path || 'no file')}${entry.line ? ':' + entry.line : ''}: ${escapeHTML(entry.message)}`;
const comparisonGroups = data => {
  const groups = [
    ['summary.newFindings', data.added],
    ['summary.resolvedFindings', data.resolved],
    ['summary.movedFindings', data.changed],
  ];
  return groups.map(([label, entries]) => `<h3>${tr(label)} (${entries.length})</h3>${entries.length ? `<ul>${entries.slice(0, 100).map(entry => {
    const changes = entry.changes ? Object.entries(entry.changes).map(([key, value]) => `${key} ${value.before ?? '—'} → ${value.after ?? '—'}`).join(', ') : '';
    return `<li>${findingLine(entry)}${changes ? ` <small>${escapeHTML(changes)}</small>` : ''}</li>`;
  }).join('')}</ul>` : `<p class="muted">${tr('summary.none', 'None in the normalized evidence.')}</p>`}`).join('');
};

$('#compare').onclick = guard(async () => {
  const baseline = $('#baseline').value;
  const current = $('#current').value;
  if (baseline === current) {
    $('#comparison').textContent = t('compare.chooseTwo', 'Choose two different runs to compare.');
    return;
  }
  const query = new URLSearchParams({baseline, current});
  const data = await api(`/api/compare?${query}`);
  $('#comparison').innerHTML = `${data.configuration_changed ? `<p class="notice">${tr('compare.configuration')}</p>` : ''}${data.source_revision_changed ? `<p class="notice">${tr('compare.revision')}</p>` : ''}${data.rules_changed ? `<p class="notice">${tr('compare.rules')}</p>` : ''}${data.tool_versions_changed ? `<p class="notice">${tr('compare.tools')}</p>` : ''}${data.environment_changed ? `<p class="notice">${tr('compare.environment')}</p>` : ''}<div class="comparison-metrics"><div><strong>${data.score_delta > 0 ? '+' : ''}${data.score_delta.toFixed(2)}</strong><span>${tr('summary.scoreDifference', 'Score difference')}</span></div><div><strong>${data.added.length}</strong><span>${tr('summary.newFindings', 'New findings')}</span></div><div><strong>${data.resolved.length}</strong><span>${tr('summary.resolvedFindings', 'Resolved findings')}</span></div><div><strong>${data.changed.length}</strong><span>${tr('summary.movedFindings', 'Moved or reclassified')}</span></div></div>${comparisonGroups(data)}<p class="muted">${tr('compare.identity', 'Matched by {method}; line moves are not new findings. Up to 100 findings per group are shown.', {method: data.identity_method})}</p>`;
});

$('#scope-changes').onclick = guard(async () => {
  const params = new URLSearchParams({base: $('#change-base').value, staged: String($('#change-staged').checked), whole_files: String($('#change-whole').checked)});
  const run = state.runs.find(item => item.id === state.selected && item.status === 'complete') || state.runs.find(item => item.status === 'complete');
  if (run) params.set('run', run.id);
  const data = await api(`/api/changes?${params}`);
  const summary = data.summary || {};
  const limitations = data.limitations?.length ? `<p class="muted">${data.limitations.map(escapeHTML).join(' · ')}</p>` : '';
  $('#changed-code').innerHTML = data.findings?.length
    ? `<div class="comparison-metrics"><div><strong>${summary.findings_scoped ?? data.findings.length}</strong><span>${tr('summary.findingsScoped', 'Findings in changed code')}</span></div><div><strong>${summary.files_changed ?? data.files_changed.length}</strong><span>${tr('summary.filesChanged', 'Files changed')}</span></div><div><strong>${summary.findings_total ?? '—'}</strong><span>${tr('summary.findingsTotal', 'Findings in full scan')}</span></div></div><ul>${data.findings.slice(0, 100).map(finding => `<li>${findingLine(finding)}</li>`).join('')}</ul>${limitations}`
    : `<p class="muted">${tr('changed.noFindings', 'No findings in the changed lines.')} ${summary.findings_total ? tr('changed.elsewhere', '{count} finding(s) exist elsewhere in the full scan.', {count: summary.findings_total}) : ''}</p>${limitations}`;
});

$('#export-history').onclick = () => {
  const url = URL.createObjectURL(new Blob([JSON.stringify(state.runs, null, 2)], {type: 'application/json'}));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'codeproof-history.json';
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$('#download-policy').onclick = () => {
  const url = URL.createObjectURL(new Blob([state.meta.policy_yaml], {type: 'text/yaml'}));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = '.codeproof.yml';
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$('#retention-apply').onclick = guard(async () => {
  const max = Number(state.meta.retention_max) || 500;
  const value = Number($('#retention-count').value);
  const status = $('#retention-status');
  if (!Number.isInteger(value) || value < 1 || value > max) {
    status.textContent = t('policy.retentionInvalid', 'Choose a whole number between 1 and {max}.', {max});
    return;
  }
  const button = $('#retention-apply');
  button.disabled = true;
  try {
    const result = await api('/api/retention', {
      method: 'POST',
      headers: repoHeaders(),
      body: JSON.stringify({retention: value}),
    });
    state.meta.retention = result.retention;
    state.cache.clear();
    await refresh();
    renderPolicyFacts();
    status.textContent = t('policy.retentionSaved', 'Retention set to {count} run(s); removed {pruned} older run(s).', {count: result.retention, pruned: result.pruned});
  } finally {
    button.disabled = false;
  }
});

$('#bundle-refresh').onclick = () => {
  guard(async () => {
    await loadBundles();
    $('#bundle-status').textContent = '';
  })();
};
$('#bundle-create-btn').onclick = () => {
  const status = $('#bundle-status');
  const run = $('#bundle-run').value;
  const name = $('#bundle-name').value.trim();
  const raw = $('#bundle-artifacts').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
  if (!run) {
    status.textContent = t('bundle.selectRun', 'Select a completed run first.');
    return;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) {
    status.textContent = t('bundle.enterName', 'Enter a bundle name using letters, digits, dots, dashes or underscores.');
    return;
  }
  if (raw.length > 20 || raw.some(value => !value || value.length > 300)) {
    status.textContent = t('bundle.invalidArtifacts', 'Use at most 20 short ROLE:PATH entries, one per line.');
    return;
  }
  const button = $('#bundle-create-btn');
  button.disabled = true;
  (async () => {
    try {
      const result = await api('/api/bundles', {
        method: 'POST', headers: repoHeaders(),
        body: JSON.stringify({
          run, name,
          description: $('#bundle-description').value.trim(),
          artifacts: raw,
          replace: $('#bundle-replace').checked,
        }),
      });
      status.textContent = t('bundle.createdOk', "Bundle '{name}' created. Checksum: {sha256}", {name: result.name, sha256: result.bundle_sha256});
      $('#bundle-detail').hidden = true;
      $('#bundle-name').value = '';
      $('#bundle-replace').checked = false;
      await loadBundles();
    } catch (exc) {
      status.textContent = exc.message;
    } finally {
      button.disabled = false;
    }
  })();
};

function readStored(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}
function writeStored(key, value) {
  try { localStorage.setItem(key, value); } catch { /* storage may be disabled */ }
}
const root = document.documentElement;
function darkActive() {
  const explicit = root.getAttribute('data-theme');
  return explicit === 'dark' || (!explicit && matchMedia('(prefers-color-scheme: dark)').matches);
}
function syncTheme() {
  const button = $('#theme-toggle');
  if (!button) return;
  const dark = darkActive();
  button.textContent = t(dark ? 'action.light' : 'action.dark', dark ? 'Light mode' : 'Dark mode');
  button.setAttribute('aria-pressed', String(dark));
}
function syncContrast() {
  const button = $('#contrast-toggle');
  if (!button) return;
  button.setAttribute('aria-pressed', String(root.getAttribute('data-contrast') === 'high'));
}
(function initPreferences() {
  const storedTheme = readStored('codeproof-theme');
  if (storedTheme) root.setAttribute('data-theme', storedTheme);
  const storedContrast = readStored('codeproof-contrast');
  if (storedContrast) root.setAttribute('data-contrast', storedContrast);
  else if (matchMedia('(prefers-contrast: more)').matches) root.setAttribute('data-contrast', 'high');
  syncTheme();
  syncContrast();
})();
$('#theme-toggle')?.addEventListener('click', () => {
  const next = darkActive() ? 'light' : 'dark';
  root.setAttribute('data-theme', next);
  writeStored('codeproof-theme', next);
  syncTheme();
});
$('#contrast-toggle')?.addEventListener('click', () => {
  const next = root.getAttribute('data-contrast') === 'high' ? 'normal' : 'high';
  root.setAttribute('data-contrast', next);
  writeStored('codeproof-contrast', next);
  syncContrast();
});
$('#locale-select')?.addEventListener('change', event => {
  state.locale = event.target.value;
  writeStored('codeproof-locale', state.locale);
  applyI18n(true);
});

function applyI18n(rerender = true) {
  const locale = state.locale || state.i18n?.default || 'en';
  state.locale = locale;
  root.lang = locale;
  $('#document-title').textContent = t('app.title', 'CodeProof · Developer workspace');
  document.querySelectorAll('[data-i18n]').forEach(element => { element.textContent = t(element.dataset.i18n, element.textContent); });
  document.querySelectorAll('[data-i18n-aria]').forEach(element => element.setAttribute('aria-label', t(element.dataset.i18nAria, element.getAttribute('aria-label') || '')));
  document.querySelectorAll('[data-i18n-placeholder]').forEach(element => element.setAttribute('placeholder', t(element.dataset.i18nPlaceholder, element.getAttribute('placeholder') || '')));
  const selector = $('#locale-select');
  if (selector) selector.value = locale;
  navigate();
  syncTheme();
  syncContrast();
  if (rerender && state.meta) {
    renderOverview();
    renderNextActions();
    renderInsights();
    renderHistory();
    renderProjects();
    renderAggregate();
    renderBundles();
    renderTools();
  }
}

document.addEventListener('keydown', event => {
  if (event.defaultPrevented) return;
  if (event.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName)) return;
  if (event.key === 'n' || event.key === 'N') {
    const button = $('#new-scan');
    if (button && !button.disabled) { button.click(); event.preventDefault(); }
  }
  if (event.key === '/') {
    const search = $('#finding-search');
    if (search) { search.focus(); event.preventDefault(); }
  }
  if (event.key === '?') {
    openModal('shortcuts-dialog', $('#shortcuts-button'));
    event.preventDefault();
  }
  if (event.key === 'Escape') document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
});

function chooseLocale(catalog) {
  const languages = [...(navigator.languages || []), navigator.language].filter(Boolean).map(value => value.toLowerCase().split('-')[0]);
  return languages.find(value => catalog.locales.includes(value)) || catalog.default;
}

async function poll() {
  try { await refresh(); } catch (exc) { error(t('error.refresh', 'Cannot refresh workspace: {message}', {message: exc.message})); }
  const busy = state.runs.some(run => run.status === 'running')
    || state.aggregate?.status === 'running';
  setTimeout(poll, busy ? 1500 : 10000);
}

navigate();
guard(async () => {
  const [meta, catalog] = await Promise.all([api('/api/workspace'), api('/api/i18n')]);
  state.meta = meta;
  state.i18n = catalog;
  const storedLocale = readStored('codeproof-locale');
  state.locale = (storedLocale && catalog.locales.includes(storedLocale)) ? storedLocale : chooseLocale(catalog);
  applyI18n(false);
  syncRepository();
  renderTools();
  await poll();
})();

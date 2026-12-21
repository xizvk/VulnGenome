(() => {
  'use strict';

  const API = '/api/v1';
  const evaluation = document.body.dataset.evaluation;
  const MAX_BYTES = 32 * 1024 * 1024;
  const VIEWS = {
    dashboard: { title: 'Command center', icon: 'grid' },
    upload: { title: 'New analysis', icon: 'plus' },
    analysis: { title: 'Analysis workbench', icon: 'analysis' },
    intelligence: { title: 'AI analyst', icon: 'spark' },
  };
  const SUGGESTIONS = ['Why is the vulnerable binary flagged?', 'What does the patch change?', 'Does this mean the program is safe?', 'What is the inferred buffer capacity?'];
  const STAGES = ['VALIDATING', 'IDENTIFYING', 'ANALYZING', 'COMPARING', 'INFERRING', 'VERIFYING', 'GENERATING_REPORT'];
  const STAGE_NAMES = ['Validate', 'Identify', 'Analyze', 'Compare', 'Infer extent', 'Verify', 'Report'];
  const $ = selector => document.querySelector(selector);
  const $$ = selector => [...document.querySelectorAll(selector)];
  if (evaluation) {
    delete VIEWS.upload;
    $$('[data-view="upload"], [data-go="upload"]').forEach(button => { button.hidden = true; });
    $('.demo-banner strong').textContent = 'Saved investigation';
    $('.demo-banner span').textContent = 'Review the recorded verdict, evidence, and analyst briefing.';
  }
  if (evaluation === 'snapshot') $('#ai-ask-form').hidden = true;
  const state = { view: 'dashboard', jobs: [], job: null, evidence: [], intelligenceId: null, intelligence: null, oldestFirst: false, uploading: false, refreshing: false, asking: false };
  let pollTimer, toastTimer, jobRequest, intelligenceRequest, renderKey, intelThreadJob = null, commandIndex = 0;

  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const fmtBytes = n => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(2)} MiB`;
  const stageName = value => STAGE_NAMES[STAGES.indexOf(value)] || String(value || 'Waiting').toLowerCase().replaceAll('_', ' ');
  const statusClass = status => ({ completed: 'good', inconclusive: 'warn', failed: 'bad' })[status] || '';
  const statusPill = status => `<span class="pill ${statusClass(status)}">${esc(String(status || 'unknown').toUpperCase())}</span>`;
  const jobPath = id => `/analyses/${encodeURIComponent(id)}`;
  const modelLabel = value => value ? String(value).split('/').pop().replace(/:.*$/, '') : 'model';
  const shortId = value => String(value ?? '').replace(/^source-/, '').replace(/^vg-/, '').slice(0, 16);
  const dateFormatter = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  function formatDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'Unknown date' : dateFormatter.format(date);
  }

  function toast(message) {
    clearTimeout(toastTimer);
    $('#toast').textContent = message;
    $('#toast').hidden = false;
    toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 5000);
  }

  let snapshot;
  async function snapshotApi(path, options) {
    snapshot ??= fetch('/evaluation/data.json').then(response => {
      if (!response.ok) throw new Error('Saved investigation unavailable');
      return response.json();
    }).catch(error => {
      snapshot = null;
      throw error;
    });
    const { record, answers, yara } = await snapshot;
    const base = jobPath(record.id);
    if (path === '/health') return { status: 'ok', evaluation: 'saved' };
    if (path === '/analyses' && !options.method) return { items: [record] };
    if (path === base) return record;
    if (path === `${base}/intelligence`) return record.result.intelligence;
    if (path === `${base}/intelligence/yara`) return yara;
    if (path === `${base}/intelligence/ask`) {
      const answer = answers[JSON.parse(options.body).question];
      if (answer) return answer;
    }
    throw new Error('This action is unavailable for the saved investigation');
  }

  async function api(path, options = {}) {
    if (evaluation === 'snapshot') return snapshotApi(path, options);
    const timeout = AbortSignal.timeout(options.method === 'POST' ? 60000 : 20000);
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
    const response = await fetch(API + path, { ...options, signal });
    let body;
    try { body = await response.json(); } catch { body = { detail: response.statusText }; }
    if (!response.ok) {
      const detail = Array.isArray(body.detail) ? body.detail.map(item => item.msg).join('; ') : body.detail;
      throw new Error(typeof detail === 'string' ? detail : `Request failed (${response.status})`);
    }
    return body;
  }

  function navigate(view, { updateHash = true, focus = true } = {}) {
    if (!VIEWS[view]) return;
    const changed = state.view !== view;
    state.view = view;
    $$('.view').forEach(section => {
      const active = section.id === `view-${view}`;
      section.hidden = !active;
      section.classList.toggle('active', active);
    });
    $$('.nav button').forEach(button => {
      const active = button.dataset.view === view;
      button.classList.toggle('active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    $('#crumb').textContent = VIEWS[view].title;
    document.title = `VulnGenome · ${VIEWS[view].title}`;
    const jobSuffix = state.job && ['analysis', 'intelligence'].includes(view) ? `/${state.job.id}` : '';
    const hash = `#${view}${jobSuffix}`;
    if (updateHash && location.hash !== hash) history.pushState(null, '', hash);
    if (changed && focus) {
      $(`#view-${view} h1`).focus({ preventScroll: true });
      window.scrollTo({ top: 0, behavior: 'instant' });
    }
    if (view === 'dashboard') refreshDashboard();
    if (view === 'upload') updateUploadState();
    if (view === 'intelligence' && state.job?.result) loadIntelligence(state.job.id);
  }

  function route() {
    const [requestedView, id] = location.hash.slice(1).split('/');
    const view = requestedView || 'dashboard';
    if (!VIEWS[view]) return;
    if (id && ['analysis', 'intelligence'].includes(view) && id !== state.job?.id) {
      openJob(id, view);
    } else navigate(view, { updateHash: false });
  }

  document.addEventListener('click', event => {
    const jobLink = event.target.closest('[data-job]');
    if (jobLink && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
      event.preventDefault();
      openJob(jobLink.dataset.job);
      return;
    }
    if (event.target.closest('[data-open-demo]')) {
      event.preventDefault();
      const demo = state.jobs.find(job => job.status === 'completed') || state.jobs[0];
      if (demo) openJob(demo.id); else { navigate('upload'); toast('Run an analysis to create a demo investigation.'); }
      return;
    }
    const button = event.target.closest('[data-go], [data-view]');
    if (button) navigate(button.dataset.go || button.dataset.view);
    if (event.target.closest('[data-retry-dashboard]')) refreshDashboard();
    if (event.target.closest('[data-clear-filters]')) {
      $('#investigation-search').value = '';
      $('#status-filter').value = 'all';
      renderInvestigations();
    }
    if (event.target.closest('[data-retry-job]') && state.job) loadJob(state.job.id);
    if (event.target.closest('[data-retry-intelligence]') && state.job) loadIntelligence(state.job.id);
  });
  window.addEventListener('hashchange', route);
  $('#refresh').addEventListener('click', async () => {
    await refreshDashboard();
    if (state.job && ['analysis', 'intelligence'].includes(state.view)) await loadJob(state.job.id);
  });

  async function refreshDashboard() {
    if (state.refreshing) return;
    state.refreshing = true;
    $('#refresh').classList.add('busy');
    $('#refresh').disabled = true;
    const [health, history] = await Promise.allSettled([api('/health'), api('/analyses')]);
    if (health.status === 'fulfilled') {
      const ready = health.value.status === 'ok' && (health.value.angr_available || evaluation);
      $('#service-state').classList.toggle('ok', ready);
      $('#service-state span').textContent = evaluation ? 'Saved evaluation' : ready ? 'Local engine online' : 'API online · engine unavailable';
    } else {
      $('#service-state').classList.remove('ok');
      $('#service-state span').textContent = 'Local API unavailable';
    }
    if (history.status === 'fulfilled') {
      state.jobs = history.value.items || [];
      for (const [key, status] of Object.entries({ total: null, completed: 'completed', inconclusive: 'inconclusive', running: 'running' })) {
        $(`#stat-${key}`).textContent = status ? state.jobs.filter(job => job.status === status).length : state.jobs.length;
      }
      $('#nav-count').textContent = state.jobs.length;
      $('#recent-count').textContent = state.jobs.length;
      $('#last-updated').textContent = `Updated ${new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' }).format(new Date())}`;
      renderInvestigations();
    } else {
      state.jobs = [];
      ['total', 'completed', 'inconclusive', 'running'].forEach(key => { $(`#stat-${key}`).textContent = '—'; });
      $('#nav-count').textContent = '—';
      $('#recent-count').textContent = '—';
      $('#recent-list').innerHTML = `<tr><td colspan="5"><div class="table-empty error">${icon('refresh')}<h3>Could not load investigations</h3><p>${esc(history.reason.message)}</p><button class="btn subtle" data-retry-dashboard>Try again</button></div></td></tr>`;
      $('#table-count').textContent = 'History unavailable';
      $('#last-updated').textContent = 'Refresh failed · retry to reconnect';
    }
    $('#refresh').classList.remove('busy');
    $('#refresh').disabled = false;
    state.refreshing = false;
  }

  function renderInvestigations() {
    const query = $('#investigation-search').value.trim().toLowerCase();
    const status = $('#status-filter').value;
    const jobs = state.jobs.filter(job => (status === 'all' || status === job.status) &&
      [job.id, job.vulnerable_name, job.patched_name].some(value => String(value || '').toLowerCase().includes(query)))
      .sort((a, b) => (state.oldestFirst ? 1 : -1) * String(a.created_at).localeCompare(String(b.created_at)));
    $('#table-count').textContent = `${jobs.length} of ${state.jobs.length} investigation${state.jobs.length === 1 ? '' : 's'}`;
    if (!jobs.length) {
      const filtered = Boolean(query || status !== 'all');
      $('#recent-list').innerHTML = `<tr><td colspan="5"><div class="table-empty"><svg class="empty-icon" aria-hidden="true"><use href="#i-${filtered ? 'search' : 'file'}"/></svg><h3>${filtered ? 'No matching investigations' : 'Your first investigation starts here'}</h3><p>${filtered ? 'Try a different artifact name, investigation ID, or status.' : 'Compare a vulnerable binary with its patched build. Every finding stays connected to its evidence.'}</p><button class="btn ${filtered ? 'subtle' : 'primary'}" ${filtered ? 'data-clear-filters' : 'data-go="upload"'}>${filtered ? 'Clear filters' : `${icon('plus')} Start new analysis`}</button></div></td></tr>`;
      return;
    }
    $('#recent-list').innerHTML = jobs.map(job => `<tr class="job-row"><td><a class="job-link" href="#analysis/${encodeURIComponent(job.id)}" data-job="${esc(job.id)}" title="${esc(job.vulnerable_name)}">${esc(job.vulnerable_name)}</a><div class="pair-secondary">↳ ${esc(job.patched_name)}</div><div class="pair-secondary">${esc(job.id.slice(0, 12))}</div></td><td>${statusPill(job.status)}</td><td><span class="stage-label">${esc(stageName(job.stage))}</span></td><td><time class="job-time" datetime="${esc(job.created_at)}" title="${esc(job.created_at)}">${esc(formatDate(job.created_at))}</time></td><td><a class="row-arrow" href="#analysis/${encodeURIComponent(job.id)}" data-job="${esc(job.id)}" aria-label="Open investigation ${esc(job.id)}">${icon('chevron')}</a></td></tr>`).join('');
  }
  $('#investigation-search').addEventListener('input', renderInvestigations);
  $('#status-filter').addEventListener('change', renderInvestigations);
  $('#sort-date').addEventListener('click', () => {
    state.oldestFirst = !state.oldestFirst;
    $('#sort-date').closest('th').setAttribute('aria-sort', state.oldestFirst ? 'ascending' : 'descending');
    $('#sort-direction').textContent = state.oldestFirst ? '↑' : '↓';
    renderInvestigations();
  });

  function updateUploadState() {
    const ready = ['vulnerable', 'patched'].every(role => Boolean($(`#${role}-file`).files[0]));
    $('#analyze-button').disabled = !ready || state.uploading;
    $('#pair-ready-dot').classList.toggle('good', ready);
    $('#pair-readiness').textContent = state.uploading ? 'Validating your comparison pair…' : ready ? 'Both artifacts selected · ready for validation' : 'Select both artifacts to continue';
    $$('.file-input, [data-remove]').forEach(input => { input.disabled = state.uploading; });
  }

  function displayFile(role) {
    const file = $(`#${role}-file`).files[0];
    const zone = $(`[data-drop="${role}"]`);
    zone.classList.toggle('has-file', Boolean(file));
    $(`[data-remove="${role}"]`).hidden = !file;
    $(`#${role}-meta`).innerHTML = file ? `<b>${esc(file.name)}</b><span>${fmtBytes(file.size)} · SHA-256 computed after intake</span>` : 'No artifact selected';
    updateUploadState();
  }
  function acceptFile(role, file) {
    if (!file) return;
    if (file.size === 0 || file.size > MAX_BYTES) {
      $(`#${role}-file`).value = '';
      displayFile(role);
      toast(file.size === 0 ? 'This file is empty. Select a non-empty ELF shared object.' : 'This artifact exceeds the 32 MiB limit. Select a smaller file.');
      return;
    }
    const transfer = new DataTransfer();
    transfer.items.add(file);
    $(`#${role}-file`).files = transfer.files;
    displayFile(role);
    $('#upload-result').hidden = true;
  }
  for (const role of ['vulnerable', 'patched']) {
    const input = $(`#${role}-file`), zone = $(`[data-drop="${role}"]`);
    input.addEventListener('change', () => input.files[0] ? acceptFile(role, input.files[0]) : displayFile(role));
    $(`[data-remove="${role}"]`).addEventListener('click', () => { input.value = ''; displayFile(role); input.focus(); });
    ['dragenter', 'dragover'].forEach(type => zone.addEventListener(type, event => {
      event.preventDefault();
      if (!state.uploading) zone.classList.add('drag');
    }));
    zone.addEventListener('dragleave', event => { if (!zone.contains(event.relatedTarget)) zone.classList.remove('drag'); });
    zone.addEventListener('drop', event => {
      event.preventDefault();
      zone.classList.remove('drag');
      if (state.uploading) return;
      if (event.dataTransfer.files.length !== 1) { toast('Drop exactly one file into each artifact slot.'); return; }
      acceptFile(role, event.dataTransfer.files[0]);
    });
  }
  // Prevent a missed file drop from navigating away and discarding the selected pair.
  window.addEventListener('dragover', event => { if (event.dataTransfer.types.includes('Files')) event.preventDefault(); });
  window.addEventListener('drop', event => { if (event.dataTransfer.types.includes('Files')) event.preventDefault(); });

  $('#analyze-button').addEventListener('click', async () => {
    const vulnerable = $('#vulnerable-file').files[0], patched = $('#patched-file').files[0];
    if (!vulnerable || !patched || state.uploading) return;
    state.uploading = true;
    updateUploadState();
    const button = $('#analyze-button'), output = $('#upload-result');
    button.textContent = 'Validating pair…';
    output.hidden = false;
    output.innerHTML = '<div class="notice">Uploading to local quarantine and validating both artifacts. The service never executes an uploaded binary.</div>';
    const form = new FormData();
    form.append('vulnerable', vulnerable);
    form.append('patched', patched);
    try {
      const job = await api('/analyses', { method: 'POST', body: form });
      output.innerHTML = `<div class="notice good">Pair accepted. Investigation ${esc(job.id)} is ready in the workbench.</div>`;
      await openJob(job.id);
      refreshDashboard();
    } catch (error) {
      output.innerHTML = `<div class="notice error" role="alert">${esc(error.message)}<br>Your selected files are retained. Check the pair and try again.</div>`;
    } finally {
      state.uploading = false;
      button.innerHTML = `Validate pair &amp; analyze ${icon('arrow')}`;
      updateUploadState();
    }
  });

  async function openJob(id, view = 'analysis') {
    clearTimeout(pollTimer);
    jobRequest?.abort();
    intelligenceRequest?.abort();
    intelligenceRequest = null;
    state.job = { id, result: null };
    state.evidence = [];
    state.intelligenceId = null;
    state.intelligence = null;
    intelThreadJob = null;
    renderKey = null;
    $('#analysis-data').hidden = true;
    $('#analysis-empty').hidden = false;
    $('#analysis-empty').innerHTML = '<span class="loading-indicator"></span><h2>Opening investigation</h2><p>Retrieving the local engine record…</p>';
    $('#analysis-subtitle').textContent = `Investigation ${id}`;
    $('#export-json').disabled = true;
    $('#export-html').disabled = true;
    $('#intel-data').hidden = true;
    $('#intel-empty').hidden = false;
    $('#intel-empty').innerHTML = '<span class="loading-indicator"></span><h2>Waiting for investigation</h2><p>The report becomes available when the engine produces an analysis record.</p>';
    $('#evidence-search').value = '';
    $('#selected-job-label').textContent = id.slice(0, 12);
    navigate(view);
    await loadJob(id);
  }

  async function loadJob(id) {
    clearTimeout(pollTimer);
    jobRequest?.abort();
    const request = new AbortController();
    jobRequest = request;
    try {
      const job = await api(jobPath(id), { signal: request.signal });
      if (state.job?.id !== id || request.signal.aborted) return;
      state.job = job;
      renderJob(job);
      if (job.result) {
        if (job.result.intelligence) {
          state.intelligenceId = id;
          renderIntelligence(job.result.intelligence);
        } else loadIntelligence(id);
      } else if (job.status !== 'running') {
        $('#intel-empty').innerHTML = '<svg class="empty-icon"><use href="#i-report"/></svg><h2>No report was produced</h2><p>This investigation ended without an analysis record. Review the worker message in the workbench.</p><button class="btn subtle" data-go="analysis">Open workbench</button>';
      }
      if (job.status === 'running') pollTimer = setTimeout(() => loadJob(id), 1200);
    } catch (error) {
      if (request.signal.aborted || state.job?.id !== id) return;
      renderKey = null;
      const message = `<h2>Could not load investigation</h2><p>${esc(error.message)}</p><button class="btn subtle" data-retry-job>Try again</button>`;
      if ($('#analysis-data').hidden) $('#analysis-empty').innerHTML = message;
      else $('#stage-note').innerHTML = `Live updates paused: ${esc(error.message)}<br><button class="btn subtle" data-retry-job>Reconnect</button>`;
      if (!state.intelligenceId) $('#intel-empty').innerHTML = message;
    }
  }

  function renderJob(job) {
    const key = `${job.id}/${job.updated_at}/${job.status}/${job.stage}`;
    if (key === renderKey) return;
    renderKey = key;
    $('#analysis-empty').hidden = true;
    $('#analysis-data').hidden = false;
    $('#job-title').textContent = `Investigation / ${job.id.slice(0, 12)}`;
    $('#analysis-subtitle').textContent = `${job.vulnerable_name} ↔ ${job.patched_name} · ${formatDate(job.created_at)}`;
    $('#selected-job-label').textContent = job.vulnerable_name;
    $('#selected-job').title = `${job.vulnerable_name} ↔ ${job.patched_name}`;
    $('#job-status').textContent = String(job.status).toUpperCase();
    $('#job-status').className = `pill ${statusClass(job.status)}`;
    $('#job-hashes').innerHTML = ['vulnerable', 'patched'].map(side => `<div class="hash-record"><span>${side.toUpperCase()} / SHA-256</span><code>${esc(job[`${side}_sha256`])}</code></div>`).join('');
    const current = STAGES.indexOf(job.stage);
    // Only a fully completed job proves that every pipeline stage completed.
    $('#progress-list').innerHTML = STAGES.map((stage, index) => {
      const active = job.status === 'running' && index === current;
      const done = job.status === 'completed' || (current >= 0 && index < current);
      return `<li class="stage ${active ? 'active' : done ? 'done' : ''}" ${active ? 'aria-current="step"' : ''}><span class="stage-number">${done ? '✓' : String(index + 1).padStart(2, '0')}</span>${STAGE_NAMES[index]}</li>`;
    }).join('');
    const note = $('#stage-note');
    note.className = `notice ${job.status === 'failed' ? 'error' : job.status === 'inconclusive' ? 'warn' : ''}`;
    note.textContent = job.error || (job.status === 'running' ? `${stageName(job.stage)} in progress. This record updates automatically.` : `Investigation ${job.status}. Review the engine outcome and model scope below.`);
    $('#export-json').disabled = !job.result;
    $('#export-html').disabled = !job.result;
    if (job.result) renderResult(job.result);
    else {
      const waiting = job.status === 'running';
      $('#result-summary').innerHTML = '';
      $('#solver-results').innerHTML = `<div class="empty">${waiting ? 'Awaiting binary-derived verification records.' : 'No verification record was produced.'}</div>`;
      $('#inference-result').textContent = waiting ? 'Waiting for automatic extent inference.' : 'No inference record was produced.';
      $('#functions-view').innerHTML = `<div class="empty">${waiting ? 'Recovering function evidence…' : 'No recovered function record.'}</div>`;
      $('#diff-view').innerHTML = `<div class="empty">${waiting ? 'Waiting for patch comparison…' : 'No comparison record.'}</div>`;
      renderEvidence();
    }
  }

  function verdictHeadline(result) {
    const verification = result.verification;
    if (!verification) return { tone: 'warn', text: 'The engine abstained — no safety conclusion follows from this record.' };
    const vuln = (verification.vulnerable || {}).status, patch = (verification.patched || {}).status;
    const VIOL = 'POTENTIAL_VIOLATION', HOLD = 'PROPERTY_HOLDS_WITHIN_MODEL';
    if (vuln === VIOL && patch === HOLD) return { tone: 'good', text: 'The vulnerable build shows a potential violation within the model, and the patch closes it.' };
    if (vuln === VIOL && patch === VIOL) return { tone: 'bad', text: 'Both builds show a potential violation — the patch did not close it in this model.' };
    if (vuln === HOLD && patch === HOLD) return { tone: 'good', text: 'Neither build showed a violation within the model.' };
    return { tone: 'warn', text: 'The engine returned a mixed or inconclusive outcome. Review each result below.' };
  }

  function renderResult(result) {
    const complete = result.analysis_status === 'COMPLETED';
    const headline = verdictHeadline(result);
    $('#result-summary').innerHTML = `<div class="verdict-headline ${headline.tone}"><span class="verdict-dot"></span><div><div class="subhead">Plain-language verdict</div><p>${esc(headline.text)}</p></div></div><div class="notice ${complete ? 'good' : 'warn'}">${complete ? 'Both artifacts produced supported solver outcomes. Review the recovered evidence and verification scope below.' : 'The engine abstained or stopped before both supported obligations completed. This is not a safety conclusion.'}</div><button class="btn primary ai-cta" data-go="intelligence">${icon('spark')} Ask the AI analyst about this result</button>`;
    $('#solver-results').innerHTML = result.verification ? ['vulnerable', 'patched'].map(side => {
      const item = result.verification[side] || {};
      const labels = { PROPERTY_HOLDS_WITHIN_MODEL: ['Holds within model', 'var(--green)'], POTENTIAL_VIOLATION: ['Potential violation', 'var(--red)'] };
      const [label, color] = labels[item.status] || ['Inconclusive', 'var(--amber)'];
      const counterexample = item.counterexample ? `<br><span>Counterexample</span> / ${esc(item.counterexample)}` : '';
      return `<div class="result-box"><h3>${side} artifact</h3><div class="solver-status" style="color:${color}">${label}</div><code class="solver-code" style="color:${color}">${esc(item.status || 'INCONCLUSIVE')}</code><div class="solver-result"><span>Solver</span> / ${esc(item.solver_result || 'not run')}<br><span>Capacity</span> / ${esc(item.capacity ?? 'not inferred')}${counterexample}</div><p class="solver-reason">${esc(item.reason || 'Bounded to recovered evidence and explored paths.')}</p></div>`;
    }).join('') : '<div class="notice warn">No symbolic result. Extent inference did not satisfy its evidence obligations.</div>';
    const selected = result.inference?.selected;
    $('#inference-result').innerHTML = selected ? `<strong class="text-green">${esc(selected.function)} → ${esc(selected.call)}</strong><br>${(result.inference.attempts || []).length} candidate attempt(s) · capacity inferred from the binary` : `<strong>Automatic extent was not recovered.</strong><br>${esc((result.abstentions || []).slice(0, 3).join(' '))}`;
    renderFunctions(result);
    const matches = result.comparison?.matches || [];
    $('#diff-view').innerHTML = matches.length ? `<div class="table-scroll"><table class="data-table"><thead><tr><th scope="col">Function</th><th scope="col">Classification</th><th scope="col">CFG blocks / before → after</th><th scope="col">Observed deltas</th></tr></thead><tbody>${matches.map(match => `<tr><td><code>${esc(match.name)}</code></td><td>${esc(match.classification)}</td><td>${esc(match.vulnerable_cfg_blocks ?? '—')} → ${esc(match.patched_cfg_blocks ?? '—')}</td><td>${(match.evidence || []).map(item => esc(item.kind)).join(', ') || 'No recorded delta'}</td></tr>`).join('')}</tbody></table></div><p class="fineprint">${esc((result.comparison.capability_limitations || []).join(' · '))}</p>` : '<div class="notice warn">No unique same-name function matches were recovered.</div>';
    state.evidence = result.evidence || [];
    renderEvidence();
  }

  function renderFunctions(result) {
    const functions = ['vulnerable', 'patched'].flatMap(side => (result.artifacts?.[side]?.analysis?.functions || []).map(fn => ({ ...fn, side })));
    if (!functions.length) {
      $('#functions-view').innerHTML = '<div class="notice warn">No CFG functions were recovered. Consult the metadata and analyzer warnings in the exported record.</div>';
      return;
    }
    const address = value => `0x${Number(value).toString(16)}`;
    $('#functions-view').innerHTML = `<div class="table-scroll"><table class="data-table"><thead><tr><th scope="col">Artifact</th><th scope="col">Function</th><th scope="col">Address</th><th scope="col">Blocks</th><th scope="col">Calls</th></tr></thead><tbody>${functions.map(fn => `<tr><td>${esc(fn.side)}</td><td><code>${esc(fn.name)}</code></td><td><code>${address(fn.address)}</code></td><td>${(fn.blocks || []).length}</td><td><div class="call-list">${(fn.calls || []).map(call => `<span class="call-tag">${esc(call.name || 'indirect')}</span>`).join('') || '—'}</div></td></tr>`).join('')}</tbody></table></div><div class="subhead">Assembly &amp; VEX / expand a function to inspect</div>${functions.map(fn => `<details class="assembly"><summary>${esc(fn.side)} / ${esc(fn.name)} / ${address(fn.address)}</summary>${(fn.blocks || []).map(block => `<div class="subhead">Block ${address(block.address)} / ${esc(block.instruction_count || 0)} instructions</div><pre>${esc((block.instructions || []).map(item => `${address(item.address)}  ${item.mnemonic} ${item.op_str}`).join('\n'))}\n\n${esc(block.vex || '')}</pre>`).join('') || '<p class="fineprint">No serialized blocks in this function record.</p>'}</details>`).join('')}`;
  }

  function renderEvidence() {
    const query = $('#evidence-search').value.trim().toLowerCase();
    const rows = state.evidence.filter(item => [item.evidence_id, item.kind, item.function, item.binary_sha256].some(value => String(value || '').toLowerCase().includes(query)));
    $('#evidence-count').textContent = query ? `${rows.length}/${state.evidence.length}` : state.evidence.length;
    $('#evidence-view').innerHTML = rows.length ? rows.map(item => `<div class="evidence-row"><div><code>${esc(item.evidence_id)}</code><p>${esc(item.kind)}${item.function ? ` / ${esc(item.function)}` : ''}</p></div><span class="evidence-hash" title="${esc(item.binary_sha256 || '')}">${esc((item.binary_sha256 || '').slice(0, 16))}</span></div>`).join('') : `<div class="empty">${query ? 'No evidence matches this filter.' : 'No evidence objects were returned.'}</div>`;
  }
  $('#evidence-search').addEventListener('input', renderEvidence);

  async function loadIntelligence(id) {
    if (state.intelligenceId === id || state.job?.id !== id || !state.job.result || intelligenceRequest) return;
    const request = new AbortController();
    intelligenceRequest = request;
    $('#intel-empty').innerHTML = '<span class="loading-indicator"></span><h2>Preparing evidence-grounded report</h2><p>Retrieving the explanation and its local sources…</p>';
    try {
      const data = await api(`${jobPath(id)}/intelligence`, { signal: request.signal });
      if (state.job?.id !== id || request.signal.aborted) return;
      state.intelligenceId = id;
      renderIntelligence(data);
    } catch (error) {
      if (request.signal.aborted || state.job?.id !== id) return;
      $('#intel-empty').innerHTML = `<h2>Report unavailable</h2><p>${esc(error.message)}</p><button class="btn subtle" data-retry-intelligence>Try again</button>`;
    } finally {
      if (intelligenceRequest === request) intelligenceRequest = null;
    }
  }

  function renderIntelligence(data) {
    state.intelligence = data;
    $('#intel-empty').hidden = true;
    $('#intel-data').hidden = false;
    const hosted = data.provider === 'hosted_llm';
    const fellBack = data.provider === 'deterministic_fallback_after_llm_error';
    $('#intel-provider').textContent = hosted ? 'HOSTED MODEL · EVIDENCE VALIDATED' : fellBack ? 'LOCAL FALLBACK · MODEL UNAVAILABLE' : 'LOCAL ANALYST';
    $('#intel-provider').className = `pill ${hosted ? 'good' : fellBack ? 'warn' : 'neutral'}`;
    $('#ai-status').className = `ai-status ${hosted ? 'connected' : fellBack ? 'fallback' : ''}`;
    $('#ai-status-text').textContent = evaluation === 'snapshot' ? 'Saved analyst briefing and suggested answers' : hosted ? `Connected · ${modelLabel(data.model)}` : fellBack ? `${modelLabel(data.model)} offline · local fallback` : 'Local analyst · no model connected';
    const explanation = data.explanation || {};
    $('#intel-explanation').innerHTML = [['Executive summary', 'summary'], ['Vulnerability mechanism', 'mechanism'], ['Patch interpretation', 'patch_interpretation'], ['Verification scope', 'verification_scope']].map(([title, key]) => `<h3>${title}</h3><p>${esc(explanation[key] || 'No explanation returned.')}</p>`).join('') + `<h3>Limitations and abstentions</h3><ul>${(explanation.limitations || []).map(item => `<li>${esc(item)}</li>`).join('')}</ul><h3>Evidence citations</h3>${(explanation.citations || []).map(citation => `<p class="report-cite">Sources / ${(citation.source_ids || []).map(esc).join(', ') || '—'}<br>Evidence / ${(citation.evidence_ids || []).map(esc).join(', ') || '—'}</p>`).join('') || '<p>No citations were returned.</p>'}`;
    const sources = data.retrieval || [];
    $('#source-count').textContent = sources.length;
    $('#intel-sources').innerHTML = sources.length ? sources.map(source => `<div class="evidence-row"><div><code>${esc(source.source_id)}</code><div class="source-path">${esc(source.path)}</div><p class="source-excerpt">${esc(source.excerpt || '')}</p><div class="source-meta"><span>SHA-256 / ${esc((source.sha256 || '').slice(0, 16))}</span><span>Match score / ${esc(source.score)}</span></div></div></div>`).join('') : '<div class="empty">No local source matched the analysis query.</div>';
    if (intelThreadJob !== state.job?.id) {
      intelThreadJob = state.job?.id;
      $('#ai-thread').innerHTML = '';
      $('#ai-suggestions').innerHTML = SUGGESTIONS.map(question => `<button type="button" class="ai-chip" data-ask="${esc(question)}">${esc(question)}</button>`).join('');
    }
  }

  function answerMarkup(data) {
    const answer = data.answer || {};
    const hosted = data.provider === 'hosted_llm';
    const fellBack = data.provider === 'deterministic_fallback_after_llm_error';
    const badge = hosted ? modelLabel(data.model) : 'Local analyst';
    const cites = (answer.citations || []).flatMap(citation => [
      ...(citation.source_ids || []).map(id => `<span class="ai-cite" title="${esc(id)}">src ${esc(shortId(id))}</span>`),
      ...(citation.evidence_ids || []).map(id => `<span class="ai-cite evidence" title="${esc(id)}">ev ${esc(shortId(id))}</span>`),
    ]).join('');
    const note = fellBack ? '<span class="ai-note">Hosted model was unavailable — answered with the local analyst, grounded in the same evidence.</span>' : '';
    const c = data.confidence;
    const conf = c ? `<div class="ai-confidence conf-${esc(String(c.level).toLowerCase())}" title="${esc(c.basis || '')} ${esc(c.reason || '')}"><span class="conf-dot"></span>Confidence · ${esc(c.level)}${c.evidence_count ? ` · grounded in ${c.evidence_count} evidence item${c.evidence_count === 1 ? '' : 's'}` : ''}</div>` : '';
    return `<div class="ai-role">${icon('spark')} Analyst · ${esc(badge)}</div><div class="ai-answer ${fellBack ? 'fallback' : ''}">${conf}<div class="ai-answer-text">${esc(answer.text || 'No answer was produced.')}</div>${note}${cites ? `<div class="ai-citations">${cites}</div>` : ''}</div>`;
  }

  async function askAnalyst(question) {
    question = String(question || '').trim();
    if (!question || state.asking) return;
    const job = state.job;
    if (!job?.id || !job.result) { toast('Open a completed investigation first.'); return; }
    state.asking = true;
    $('#ai-send').disabled = true;
    $('#ai-question').value = '';
    const thread = $('#ai-thread');
    thread.insertAdjacentHTML('beforeend', `<div class="ai-msg user">${esc(question)}</div>`);
    const pending = document.createElement('div');
    pending.className = 'ai-msg analyst';
    pending.innerHTML = `<div class="ai-role">${icon('spark')} Analyst</div><div class="ai-answer pending"><span class="loading-indicator"></span>Reading the evidence…</div>`;
    thread.appendChild(pending);
    pending.scrollIntoView({ block: 'nearest' });
    try {
      const data = await api(`${jobPath(job.id)}/intelligence/ask`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ question }) });
      if (state.job?.id !== job.id) return;
      pending.innerHTML = answerMarkup(data);
    } catch (error) {
      pending.innerHTML = `<div class="ai-role">${icon('spark')} Analyst</div><div class="ai-answer fallback">The analyst could not answer: ${esc(error.message)}<span class="ai-note">Rephrase and ask again. The verdict and evidence in the workbench are unchanged.</span></div>`;
    } finally {
      state.asking = false;
      $('#ai-send').disabled = false;
      pending.scrollIntoView({ block: 'nearest' });
    }
  }
  $('#ai-ask-form').addEventListener('submit', event => { event.preventDefault(); askAnalyst($('#ai-question').value); });
  $('#ai-suggestions').addEventListener('click', event => {
    const chip = event.target.closest('[data-ask]');
    if (chip) askAnalyst(chip.dataset.ask);
  });

  function yaraMarkup(data) {
    const hosted = data.provider === 'hosted_llm';
    const fellBack = data.provider === 'deterministic_fallback_after_llm_error';
    const badge = hosted ? `${modelLabel(data.model)} · model-selected strings` : fellBack ? `${modelLabel(data.model)} offline · local draft` : 'Local draft';
    const rationale = data.rationale ? `<p class="yara-rationale">${esc(data.rationale)}</p>` : '';
    return `<div class="yara-card"><div class="yara-top"><span class="yara-badge ${hosted ? 'good' : 'neutral'}">${icon('spark')} ${esc(badge)}</span><button type="button" class="btn ghost" id="yara-copy">Copy rule</button></div>${rationale}<pre class="yara-code" id="yara-code">${esc(data.rule || '')}</pre><p class="yara-caveat">${icon('shield')} ${esc(data.caveat || '')}</p></div>`;
  }
  async function drawYara() {
    const job = state.job;
    if (!job?.id || !job.result) { toast('Open a completed investigation first.'); return; }
    const btn = $('#ai-yara-btn'), box = $('#ai-yara');
    btn.disabled = true;
    box.innerHTML = '<div class="ai-answer pending"><span class="loading-indicator"></span>Drafting a rule from the evidence…</div>';
    try {
      const data = await api(`${jobPath(job.id)}/intelligence/yara`, { method: 'POST' });
      if (state.job?.id !== job.id) return;
      box.innerHTML = yaraMarkup(data);
      const copy = $('#yara-copy');
      if (copy) copy.addEventListener('click', () => {
        const text = data.rule || '';
        Promise.resolve(navigator.clipboard && navigator.clipboard.writeText(text))
          .then(ok => { if (ok === undefined) throw new Error('no clipboard'); toast('YARA rule copied.'); })
          .catch(() => { const pre = $('#yara-code'); if (pre) { const range = document.createRange(); range.selectNodeContents(pre); const sel = getSelection(); sel.removeAllRanges(); sel.addRange(range); } toast('Rule selected — press Ctrl/Cmd-C.'); });
      });
    } catch (error) {
      box.innerHTML = `<div class="ai-answer fallback">Could not draft a rule: ${esc(error.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  }
  $('#ai-yara-btn').addEventListener('click', drawYara);

  for (const format of ['json', 'html']) {
    $(`#export-${format}`).addEventListener('click', () => {
      if (!state.job?.result) return;
      location.href = evaluation === 'snapshot' ? `/evaluation/report.${format}` : `${API}${jobPath(state.job.id)}/report?format=${format}`;
    });
  }

  const dialog = $('#command-dialog');
  function renderCommands() {
    const query = $('#command-search').value.toLowerCase().trim();
    const views = Object.entries(VIEWS).filter(([, view]) => view.title.toLowerCase().includes(query)).map(([key, view]) => `<button data-command-view="${key}">${icon(view.icon)}<span>${view.title}</span><small>View</small></button>`);
    const jobs = state.jobs.filter(job => [job.id, job.vulnerable_name, job.patched_name].some(value => String(value || '').toLowerCase().includes(query))).slice(0, 8).map(job => `<button data-command-job="${esc(job.id)}">${icon('file')}<span>${esc(job.vulnerable_name)}</span><small>${esc(job.id.slice(0, 8))}</small></button>`);
    $('#command-results').innerHTML = [...views, ...jobs].join('') || '<div class="empty">No matching views or investigations.</div>';
    commandIndex = 0;
    highlightCommand();
  }
  function highlightCommand() {
    $$('#command-results button').forEach((button, index) => button.classList.toggle('selected', index === commandIndex));
  }
  function executeCommand(button) {
    if (!button) return;
    dialog.close();
    if (button.dataset.commandJob) openJob(button.dataset.commandJob);
    else navigate(button.dataset.commandView);
  }
  $('#open-command').addEventListener('click', () => {
    if (dialog.open) return;
    $('#command-search').value = '';
    renderCommands();
    dialog.showModal();
    $('#command-search').focus();
  });
  $('#close-command').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', event => {
    if (event.target === dialog) {
      const rect = dialog.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) dialog.close();
    }
    executeCommand(event.target.closest('[data-command-view], [data-command-job]'));
  });
  $('#command-search').addEventListener('input', renderCommands);
  $('#command-search').addEventListener('keydown', event => {
    const buttons = $$('#command-results button');
    if (['ArrowDown', 'ArrowUp'].includes(event.key) && buttons.length) {
      event.preventDefault();
      commandIndex = (commandIndex + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % buttons.length;
      highlightCommand();
      buttons[commandIndex].scrollIntoView({ block: 'nearest' });
    } else if (event.key === 'Enter') {
      event.preventDefault();
      executeCommand(buttons[commandIndex]);
    }
  });
  document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (dialog.open) dialog.close();
      else $('#open-command').click();
    }
  });

  // Refresh history while work is active without moving focus or resetting filters.
  setInterval(() => {
    if (!document.hidden && state.view === 'dashboard' && state.jobs.some(job => job.status === 'running')) refreshDashboard();
  }, 10000);
  $$('.icon').forEach(svg => svg.setAttribute('aria-hidden', 'true'));
  refreshDashboard();
  route();
})();

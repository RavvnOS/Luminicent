(() => {
  const state = {
    sessionId: null,
    sessionToken: null,
    reportId: null,
    csrfToken: null,
    status: 'IDLE',
    progress: 0,
    logs: [],
    report: null,
    metrics: null,
    socket: null,
    stopRequested: false,
    repos: [],
    user: null,
    selectedRepo: null,
    branches: [],
    selectedBranch: 'main',
    githubLoaded: false,
    githubLoading: false,
    lastLog: null,
    lastLogAt: 0,
    backendAvailable: null,
    scanRequestPending: false,
    uploading: false,
  };

  const byId = (id) => document.getElementById(id);
  const escapeHTML = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[char]);

  function showError(message, target = 'global-error') {
    const alert = byId(target);
    if (!alert) return;
    if (target === 'global-error') alert.textContent = message || '';
    else byId('github-error-message').textContent = message || '';
    alert.hidden = !message;
  }

  function setAuthenticationStatus(message) {
    byId('authentication-status').textContent = message;
  }

  async function loadApplicationStatus() {
    const heading = byId('availability-heading');
    const status = byId('application-status');
    try {
      const health = await requestJSON('/api/health');
      state.backendAvailable = health.ok === true && health.persistenceReady === true;
      heading.dataset.state = state.backendAvailable ? 'ready' : 'unavailable';
      status.textContent = state.backendAvailable
        ? 'Application available · storage ready'
        : 'Application unavailable · storage not ready';
    } catch (_error) {
      state.backendAvailable = false;
      heading.dataset.state = 'unavailable';
      status.textContent = 'Backend unavailable · could not verify storage';
    }
  }

  function appendLog(type, message) {
    const value = typeof message === 'string' ? message : message?.message || message?.data || message?.output || '';
    if (!value) return;
    const normalizedType = String(type || 'info').toLowerCase();
    const key = `${normalizedType}:${value}`;
    const now = Date.now();
    if (state.lastLog === key && now - state.lastLogAt < 500) return;
    state.lastLog = key;
    state.lastLogAt = now;
    state.logs.push({ type: normalizedType, data: value });
    if (state.logs.length > 2000) state.logs.splice(0, state.logs.length - 2000);
    renderLogs();
  }

  function renderLogs() {
    const output = byId('terminal-output');
    if (state.logs.length === 0) {
      output.innerHTML = '<div class="log-line idle">Waiting for terminal output...</div>';
    } else {
      output.innerHTML = state.logs.map((log) => `<div class="log-line ${escapeHTML(log.type)}"><span class="log-type">[${escapeHTML(log.type.toUpperCase())}]</span><span class="log-content">${escapeHTML(log.data)}</span></div>`).join('');
    }
    output.scrollTop = output.scrollHeight;
  }

  function setLogConnectionStatus(connected) {
    const indicator = byId('logs-connection-status');
    indicator.dataset.state = connected ? 'connected' : 'disconnected';
    byId('logs-connection-label').textContent = connected
      ? 'CONNECTED · NO DEPLOYMENT'
      : 'DISCONNECTED';
  }

  const stageForStatus = (status) => {
    if (['UPLOADING', 'DOWNLOAD', 'FETCH_REPO'].includes(status)) return 'upload';
    if (['EXTRACTING', 'EXTRACTED'].includes(status)) return 'extract';
    if (['ANALYZING', 'STARTING_BUILD', 'BUILD_LOG', 'BUILD_IMAGE'].includes(status)) return 'analyze';
    if (['CLEANUP', 'FINISHED'].includes(status)) return 'finish';
    return status === 'ERROR' || status === 'BUILD_FAILED' || status === 'CONTAINER_FAILED' ? 'error' : 'upload';
  };

  const detailForStatus = (status) => ({
    UPLOADING: 'Preparing upload and assigning a session.',
    DOWNLOAD: 'Downloading the selected GitHub repository.',
    EXTRACTING: 'Validating and safely extracting the ZIP archive.',
    EXTRACTED: 'Archive extracted; static checks are starting.',
    ANALYZING: 'Running static security and dependency checks.',
    STARTING_BUILD: 'Project execution is disabled.',
    BUILD_LOG: 'Project execution is disabled.',
    BUILD_IMAGE: 'Project execution is disabled.',
    BUILD_FAILED: 'No project build was run.',
    RUN_CONTAINER: 'Project execution is disabled.',
    CONTAINER_RUNNING: 'Project execution is disabled.',
    RUNTIME_LOG: 'Project execution is disabled.',
    RUNNING: 'Static analysis is in progress.',
    STOPPING: 'Cancelling the static scan request.',
    CLEANUP: 'Cleaning temporary scan files.',
    FINISHED: 'Static analysis completed and a report was returned.',
    QUEUED: 'Request accepted; no scan report is available yet.',
    CANCELLED: 'Session closed. No project execution was performed.',
    UNAVAILABLE: 'Scanning is unavailable; your project was not processed.',
    ERROR: 'Static analysis did not produce a report.',
    CLEANUP_ERROR: 'The scan session could not be cleaned up.',
  })[status] || 'Waiting for pipeline activity.';

  function updatePipeline(status, percent) {
    state.status = status || state.status;
    if (Number.isFinite(Number(percent))) state.progress = Math.max(0, Math.min(100, Number(percent)));
    byId('pipeline-panel').hidden = !state.sessionId;
    byId('session-id').textContent = state.sessionId || '';
    const statusBadge = byId('deployment-status');
    statusBadge.textContent = state.status;
    statusBadge.className = `status-badge ${state.status.toLowerCase()}`;
    byId('status-detail').textContent = detailForStatus(state.status);
    byId('deployment-progress').value = state.progress;
    byId('deployment-progress-value').textContent = `${state.progress}%`;

    const currentStage = stageForStatus(state.status);
    const order = ['upload', 'extract', 'analyze', 'finish'];
    document.querySelectorAll('.pipeline-stage').forEach((stage) => {
      const stageId = stage.dataset.stage;
      const stageIndex = order.indexOf(stageId);
      const currentIndex = order.indexOf(currentStage);
      stage.classList.toggle('active', stageId === currentStage);
      stage.classList.toggle('complete', currentIndex >= 0 && stageIndex < currentIndex);
      stage.classList.toggle('failed', currentStage === 'error' && stageId === 'analyze');
      const loader = stage.querySelector('.stage-loader');
      if (stageId === currentStage && !loader && !['FINISHED', 'ERROR', 'BUILD_FAILED', 'CLEANUP_ERROR'].includes(state.status)) {
        const indicator = document.createElement('span');
        indicator.className = 'stage-loader';
        indicator.setAttribute('aria-hidden', 'true');
        stage.append(indicator);
      } else if ((stageId !== currentStage || ['FINISHED', 'ERROR', 'BUILD_FAILED', 'CLEANUP_ERROR'].includes(state.status)) && loader) {
        loader.remove();
      }
    });
    document.querySelectorAll('.pipeline-connector').forEach((connector, index) => {
      const currentIndex = order.indexOf(currentStage);
      connector.classList.toggle('complete', currentIndex > index);
    });

    const terminal = ['FINISHED', 'ERROR', 'BUILD_FAILED', 'CONTAINER_FAILED', 'CLEANUP_ERROR', 'CANCELLED', 'UNAVAILABLE'].includes(state.status);
    byId('stop-deployment').hidden = !state.sessionId || terminal;
    byId('stop-deployment').disabled = state.status === 'STOPPING';
  }

  function beginSession(session) {
    state.sessionId = session.sessionId;
    state.sessionToken = session.sessionToken;
    state.logs = [];
    state.report = null;
    state.reportId = null;
    state.metrics = null;
    state.stopRequested = false;
    state.scanRequestPending = true;
    byId('report-section').hidden = true;
    byId('runtime-metrics').hidden = true;
    showError('');
    renderLogs();
    updatePipeline('UPLOADING', 0);
    joinSessionSocket();
  }

  function completeSession(sessionId, report) {
    state.sessionId = sessionId || state.sessionId;
    if (report) {
      try {
        renderReport(report);
        state.scanRequestPending = false;
        updatePipeline('FINISHED', 100);
      } catch (_error) {
        state.scanRequestPending = false;
        updatePipeline('ERROR', state.progress);
        showError('The backend returned a malformed scan report. No successful result is available.');
      }
    } else {
      updatePipeline('QUEUED', state.progress);
    }
  }

  function joinSessionSocket() {
    if (!state.socket?.connected || !state.sessionId || !state.sessionToken) return;
    state.socket.emit('joinSession', {
      sessionId: state.sessionId,
      sessionToken: state.sessionToken
    }, (result) => {
      if (!result?.success) showError('Live session access could not be verified. Reload and sign in again.');
    });
  }

  function formatBytes(value) {
    const number = Number(value) || 0;
    if (number < 1024) return `${number} B`;
    if (number < 1024 * 1024) return `${(number / 1024).toFixed(1)} KB`;
    return `${(number / (1024 * 1024)).toFixed(1)} MB`;
  }

  function renderMetrics(metrics) {
    if (!metrics || typeof metrics !== 'object') return;
    state.metrics = metrics;
    byId('runtime-metrics').hidden = false;
    byId('metric-cpu').textContent = `${Number(metrics.cpuUsage || 0).toFixed(2)}%`;
    const memory = Number(metrics.memoryUsage || 0);
    const limit = Number(metrics.memoryLimit || 0);
    const percentage = Number(metrics.memoryPercent || 0);
    byId('metric-memory').textContent = `${formatBytes(memory)}${limit ? ` / ${formatBytes(limit)} (${percentage.toFixed(1)}%)` : ''}`;
    byId('metric-rx').textContent = formatBytes(metrics.networkRx);
    byId('metric-tx').textContent = formatBytes(metrics.networkTx);
  }

  function connectSocket() {
    if (typeof window.io !== 'function' || !state.csrfToken || state.socket) {
      showError('Realtime client could not load. Deployment status and logs may be unavailable.');
      setLogConnectionStatus(false);
      return;
    }
    setLogConnectionStatus(false);
    const socket = window.io({
      path: '/socket.io',
      auth: { csrfToken: state.csrfToken },
      transports: ['polling', 'websocket'],
      reconnection: true,
      reconnectionAttempts: 5,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
      timeout: 10000,
    });
    state.socket = socket;
    socket.on('connect', () => {
      setLogConnectionStatus(true);
      joinSessionSocket();
    });
    socket.on('connect_error', () => {
      setLogConnectionStatus(false);
      showError('Unable to connect to backend realtime updates. Live logs may be unavailable.');
    });
    socket.on('disconnect', (reason) => {
      setLogConnectionStatus(false);
      if (reason !== 'io client disconnect') showError('Realtime connection to the backend was interrupted.');
    });
    socket.on('status', (data = {}) => {
      if (state.sessionId && data.sessionId && data.sessionId !== state.sessionId) return;
      if (!state.sessionId && data.sessionId) return;
      if (data.status === 'FINISHED' && !state.report) {
        if (!state.scanRequestPending) {
          updatePipeline('UNAVAILABLE', state.progress);
          showError('The scan finished without a report. No successful result is available.');
        }
        return;
      }
      updatePipeline(data.status || 'IDLE', data.percent);
      if (data.message) appendLog(data.type || 'status', data.message);
      if (['ERROR', 'BUILD_FAILED', 'CONTAINER_FAILED', 'CLEANUP_ERROR'].includes(data.status)) {
        showError(data.error || data.message || 'An error occurred during deployment.');
      }
    });
    socket.on('terminal_output', (data = {}) => {
      if (data.sessionId && state.sessionId && data.sessionId !== state.sessionId) return;
      appendLog(data.type || 'runtime', data.message || data.data);
    });
    socket.on('build_log', (data = {}) => {
      if (data.sessionId && state.sessionId && data.sessionId !== state.sessionId) return;
      appendLog('build', data.data);
    });
    socket.on('runtime_log', (data = {}) => {
      if (data.sessionId && state.sessionId && data.sessionId !== state.sessionId) return;
      appendLog('runtime', data.data);
    });
    socket.on('docker_stats', (data = {}) => {
      if (data.sessionId && state.sessionId && data.sessionId !== state.sessionId) return;
      renderMetrics(data.metrics);
    });
    socket.on('CONTAINER_METRICS', (data = {}) => {
      if (data.sessionId && state.sessionId && data.sessionId !== state.sessionId) return;
      renderMetrics(data.metrics);
    });
    socket.on('production-report', (data = {}) => {
      const incomingSessionId = data.sessionId || state.sessionId;
      if (state.sessionId && incomingSessionId && incomingSessionId !== state.sessionId) return;
      const report = data.report || data;
      if (report && typeof report === 'object') {
        try {
          renderReport(report);
          if (['IDLE', 'UPLOADING', 'EXTRACTING', 'EXTRACTED', 'ANALYZING'].includes(state.status)) {
            updatePipeline('RUNNING', Math.max(state.progress, 80));
          }
        } catch (_error) {
          state.report = null;
          updatePipeline('ERROR', state.progress);
          showError('The backend returned a malformed scan report. No successful result is available.');
        }
      }
    });
  }

  function setSource(source) {
    const github = source === 'github';
    showError('');
    showError('', 'github-error');
    byId('upload-panel').hidden = github;
    byId('github-panel').hidden = !github;
    document.querySelectorAll('.source-btn').forEach((button) => {
      const active = button.dataset.source === source;
      button.classList.toggle('active', active);
      button.setAttribute('aria-selected', String(active));
      button.tabIndex = active ? 0 : -1;
    });
    if (github && !state.githubLoaded) loadGitHubSession();
  }

  const isMutatingMethod = (method) => !['GET', 'HEAD', 'OPTIONS'].includes(String(method || 'GET').toUpperCase());

  function explainRequestError(error) {
    if (error.status === 401) return 'Authentication required or expired. Sign in from the GitHub Repo tab, then retry.';
    if (error.status === 400) return 'The request or selected file is invalid. Check the input and try again.';
    if (error.status === 403) return 'This request could not be verified. Reload the page and sign in again.';
    if (error.status === 503 && /disabled|worker unavailable/i.test(error.message)) {
      return 'Scanning is unavailable; your project was not processed.';
    }
    if (error.status === 503) return 'The service is temporarily unavailable. No scan result was produced.';
    if (error.status >= 500) return 'The service encountered an error. No scan result was produced.';
    return error.message || 'The request could not be completed.';
  }

  async function requestJSON(path, options = {}) {
    let response;
    try {
      const headers = new Headers(options.headers || {});
      if (isMutatingMethod(options.method) && state.csrfToken) {
        headers.set('X-Luminicent-CSRF', state.csrfToken);
      }
      response = await fetch(path, {
        credentials: 'same-origin',
        ...options,
        headers
      });
    } catch (_error) {
      const error = new Error('Backend unavailable. Check that the backend service is running.');
      error.networkFailure = true;
      throw error;
    }
    const bodyText = await response.text();
    let data = {};
    if (bodyText) {
      try { data = JSON.parse(bodyText); } catch (_error) { data = {}; }
    }
    if (!response.ok) {
      const error = new Error(data.error || `Request failed with status ${response.status}.`);
      error.status = response.status;
      error.code = data.code;
      throw error;
    }
    return data;
  }

  function setGithubLoading(loading) {
    state.githubLoading = loading;
    byId('github-loading').hidden = !loading;
    byId('github-auth').hidden = loading || Boolean(state.user);
    byId('github-repositories').hidden = loading || !state.user;
  }

  async function loadGitHubSession() {
    state.githubLoaded = true;
    setGithubLoading(true);
    showError('', 'github-error');
    try {
      const { user } = await ensureBrowserSession();
      state.user = user;
      byId('github-avatar').src = safeAvatarURL(user.avatar_url);
      byId('github-avatar').alt = `${user.login || 'GitHub user'} avatar`;
      byId('github-login-name').textContent = `@${user.login || ''}`;
      setAuthenticationStatus(`Signed in as @${user.login || 'GitHub user'}`);
      setGithubLoading(false);
      await loadRepositories();
    } catch (error) {
      state.user = null;
      state.csrfToken = null;
      setGithubLoading(false);
      if (error.status === 401) {
        setAuthenticationStatus('Sign-in required');
      } else {
        setAuthenticationStatus('Could not verify sign-in');
        showError(explainRequestError(error), 'github-error');
      }
    }
  }

  async function ensureBrowserSession() {
    if (state.user && state.csrfToken) return { user: state.user, csrfToken: state.csrfToken };
    const user = await requestJSON('/api/github/user');
    const csrf = await requestJSON('/api/csrf');
    if (typeof csrf.csrfToken !== 'string' || csrf.csrfToken.length === 0) {
      throw new Error('The server did not issue a browser security token.');
    }
    state.user = user;
    state.csrfToken = csrf.csrfToken;
    connectSocket();
    return { user, csrfToken: csrf.csrfToken };
  }

  function safeAvatarURL(value) {
    try {
      const url = new URL(value);
      return url.protocol === 'https:' && url.hostname === 'avatars.githubusercontent.com' ? url.href : '';
    } catch (_error) {
      return '';
    }
  }

  async function loadRepositories() {
    if (!state.user) return;
    const refresh = byId('repo-refresh');
    refresh.disabled = true;
    refresh.textContent = 'Loading repositories...';
    try {
      const repos = await requestJSON('/api/github/repos?page=1&per_page=100');
      state.repos = Array.isArray(repos) ? repos : [];
      renderRepositories();
      showError('', 'github-error');
    } catch (error) {
      if (error.status === 401) {
        state.user = null;
        state.csrfToken = null;
        state.repos = [];
        setAuthenticationStatus('Sign-in required');
        setGithubLoading(false);
      }
      showError(explainRequestError(error), 'github-error');
    } finally {
      refresh.disabled = false;
      refresh.textContent = 'Refresh repositories';
    }
  }

  function renderRepositories() {
    const query = byId('repo-search').value.trim().toLowerCase();
    const matches = state.repos.map((repo, index) => ({ repo, index })).filter(({ repo }) => {
      const haystack = `${repo.name || ''} ${repo.full_name || ''} ${repo.description || ''}`.toLowerCase();
      return haystack.includes(query);
    });
    byId('repo-list').innerHTML = matches.map(({ repo, index }) => `
      <article class="repo-item ${state.selectedRepo?.id === repo.id ? 'selected' : ''}">
        <div class="repo-info">
          <div class="repo-name-row"><span class="repo-name">${escapeHTML(repo.name)}</span><span class="repo-badge ${repo.private ? 'private' : 'public'}">${repo.private ? 'Private' : 'Public'}</span></div>
          <p class="repo-full-name">${escapeHTML(repo.full_name)}</p>
          <div class="repo-meta"><span>${escapeHTML(repo.default_branch || 'main')}</span><span>${escapeHTML(repo.description || 'No description')}</span></div>
        </div>
        <button class="select-btn" type="button" data-repo-index="${index}" aria-label="Select ${escapeHTML(repo.full_name || repo.name)}">Select</button>
      </article>`).join('');
    byId('repo-empty').hidden = matches.length !== 0;
  }

  async function selectRepository(index) {
    const repo = state.repos[index];
    if (!repo) return;
    state.selectedRepo = repo;
    state.branches = [];
    state.selectedBranch = repo.default_branch || 'main';
    byId('selected-repo-name').textContent = repo.full_name || repo.name;
    byId('selected-repo-visibility').textContent = repo.private ? 'Private' : 'Public';
    byId('selected-repo-panel').hidden = false;
    byId('branch-loading').hidden = false;
    byId('deploy-repo').disabled = true;
    renderRepositories();
    renderBranchOptions();
    showError('', 'github-error');
    try {
      const params = new URLSearchParams({ owner: repo.owner?.login || '', repo: repo.name || '' });
      const branches = await requestJSON(`/api/github/branches?${params.toString()}`);
      state.branches = Array.isArray(branches) ? branches : [];
      const defaultBranch = state.branches.find((branch) => branch.default)?.name || repo.default_branch || state.branches[0]?.name || 'main';
      state.selectedBranch = defaultBranch;
      renderBranchOptions();
    } catch (error) {
      showError(explainRequestError(error), 'github-error');
    } finally {
      byId('branch-loading').hidden = true;
      byId('deploy-repo').disabled = state.branches.length === 0;
    }
  }

  function renderBranchOptions() {
    const select = byId('branch-select');
    const options = state.branches.length ? state.branches : [{ name: state.selectedBranch || 'main' }];
    select.innerHTML = options.map((branch) => `<option value="${escapeHTML(branch.name)}">${escapeHTML(branch.name)}</option>`).join('');
    select.value = state.selectedBranch;
  }

  async function scanGithubRepository() {
    const repo = state.selectedRepo;
    const owner = repo?.owner?.login;
    const name = repo?.name;
    const branch = state.selectedBranch;
    if (!owner || !name || !branch || state.uploading) return;

    state.uploading = true;
    state.report = null;
    const scanButton = byId('deploy-repo');
    scanButton.disabled = true;
    scanButton.textContent = 'Scanning Repository...';
    byId('report-section').replaceChildren();
    byId('report-section').hidden = true;
    showError('', 'github-error');

    let session;
    try {
      await ensureBrowserSession();
      session = await requestJSON('/api/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      if (!session || typeof session.sessionId !== 'string' || typeof session.sessionToken !== 'string') {
        throw new Error('The server did not issue a valid scan capability.');
      }

      beginSession(session);
      updatePipeline('DOWNLOAD', 10);
      const result = await requestJSON('/api/github/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          owner,
          repo: name,
          branch,
          sessionId: session.sessionId,
          sessionToken: session.sessionToken
        })
      });
      if (!result || result.success !== true || result.sessionId !== session.sessionId) {
        throw new Error('The server did not confirm a completed scan.');
      }
      if (typeof result.reportId !== 'string') {
        throw new Error('The server did not return a persisted report identifier.');
      }
      renderReport(result.report, result.reportId);
      state.scanRequestPending = false;
      state.sessionToken = null;
      updatePipeline('FINISHED', 100);
      showError('', 'github-error');
      void loadPreviousReports();
    } catch (error) {
      state.scanRequestPending = false;
      state.report = null;
      byId('report-section').hidden = true;
      let cleanupFailed = false;
      if (session?.sessionId && session?.sessionToken && state.csrfToken) {
        try {
          await requestJSON('/api/cleanup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(session)
          });
        } catch (cleanupError) {
          cleanupFailed = cleanupError.status !== 404;
        }
      }
      state.sessionToken = null;
      if (error.status === 401) {
        state.user = null;
        state.csrfToken = null;
        setAuthenticationStatus('Sign-in required');
      }
      updatePipeline('ERROR', state.progress);
      const message = error.status === undefined && /report|capability|confirm/.test(error.message || '')
        ? error.message
        : explainRequestError(error);
      showError(cleanupFailed ? `${message} The scan session cleanup request also failed.` : message, 'github-error');
    } finally {
      state.uploading = false;
      scanButton.disabled = state.branches.length === 0 || !state.selectedBranch;
      scanButton.textContent = 'Scan Repository';
    }
  }

  function reportTextElement(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = String(value ?? '');
    return element;
  }

  function formatCoverageEvidence(value) {
    if (Array.isArray(value)) {
      return value.map((entry) => {
        if (!entry || typeof entry !== 'object') return String(entry);
        return Object.entries(entry).map(([key, item]) => `${key}=${String(item)}`).join(' ');
      }).join('; ');
    }
    if (value && typeof value === 'object') return JSON.stringify(value);
    return String(value);
  }

  function getCoverageView(scan) {
    const coverageStates = ['completed', 'partial', 'skipped', 'unsupported', 'failed'];
    const checks = scan.checks;
    const rawMetadata = scan.coverage;
    const metadata = rawMetadata && typeof rawMetadata === 'object' && !Array.isArray(rawMetadata)
      ? rawMetadata
      : null;
    const counts = Object.fromEntries(coverageStates.map((status) => [
      status,
      checks.filter((check) => check.status === status).length
    ]));
    const categoryGroups = new Map();
    for (const check of checks) {
      const id = typeof check.category === 'string' && check.category.trim()
        ? check.category
        : 'uncategorized';
      const name = typeof check.categoryName === 'string' && check.categoryName.trim()
        ? check.categoryName
        : 'Uncategorized checks';
      const group = categoryGroups.get(id) || {
        id,
        name,
        checks: [],
        reasons: [],
        findingCount: 0
      };
      group.checks.push(check);
      group.findingCount += Number.isSafeInteger(check.findingCount)
        ? check.findingCount
        : 0;
      if (check.reason && !group.reasons.some((reason) => reason.code === check.reason.code)) {
        group.reasons.push(check.reason);
      }
      categoryGroups.set(id, group);
    }

    const statusPriority = ['failed', 'partial', 'unsupported', 'skipped', 'completed'];
    const categories = [...categoryGroups.values()].map((category) => {
      category.status = statusPriority.find((status) =>
        category.checks.some((check) => check.status === status)
      );
      return category;
    });
    const status = checks.length > 0 && checks.every((check) => check.status === 'completed')
      ? 'completed'
      : 'partial';
    const countsMismatch = metadata?.counts !== undefined &&
      (!metadata.counts || typeof metadata.counts !== 'object' ||
        Array.isArray(metadata.counts) || coverageStates.some((coverageStatus) =>
          !Number.isSafeInteger(metadata.counts[coverageStatus]) ||
          metadata.counts[coverageStatus] !== counts[coverageStatus]
        ));
    let categoriesMismatch = metadata?.categories !== undefined &&
      !Array.isArray(metadata.categories);
    if (!categoriesMismatch && Array.isArray(metadata?.categories)) {
      const memberships = new Map();
      for (const category of metadata.categories) {
        if (!category || typeof category !== 'object' || Array.isArray(category) ||
            !Array.isArray(category.checks)) {
          categoriesMismatch = true;
          break;
        }
        for (const checkId of category.checks) {
          if (typeof checkId !== 'string') {
            categoriesMismatch = true;
            break;
          }
          memberships.set(checkId, (memberships.get(checkId) || 0) + 1);
        }
        if (categoriesMismatch) break;
      }
      categoriesMismatch = categoriesMismatch ||
        memberships.size !== checks.length ||
        checks.some((check) => memberships.get(check.id) !== 1);
    }
    const metadataInconsistent = rawMetadata !== undefined && !metadata ||
      countsMismatch ||
      metadata?.checkCount !== undefined &&
        (!Number.isSafeInteger(metadata.checkCount) || metadata.checkCount !== checks.length) ||
      scan.status !== undefined && scan.status !== status ||
      metadata?.status !== undefined && metadata.status !== status ||
      categoriesMismatch;

    return {
      status,
      checkCount: checks.length,
      counts,
      categories,
      inventory: metadata && metadata.inventory,
      metadataInconsistent,
      metadataFallback: metadataInconsistent || scan.status === undefined || !metadata ||
        metadata.status === undefined ||
        metadata.checkCount === undefined || metadata.counts === undefined ||
        metadata.categories === undefined
    };
  }

  function validateStaticReport(report) {
    const normalizeRiskLabel = (value) =>
      typeof value === 'string' ? value.trim().toLowerCase() : '';
    const compareText = (left, right) => {
      const leftText = String(left);
      const rightText = String(right);
      return leftText < rightText ? -1 : leftText > rightText ? 1 : 0;
    };
    const canonicalize = (value) => {
      if (Array.isArray(value)) return value.map(canonicalize);
      if (!value || typeof value !== 'object') return value;
      return Object.fromEntries(Object.keys(value).sort(compareText)
        .map((key) => [key, canonicalize(value[key])]));
    };
    const getCategory = (issue) => {
      if (issue.category) return issue.category;
      const categoryByCheck = {
        secret_pattern_search: 'credentials',
        injection_pattern_search: 'injection',
        unsafe_deserialization_pattern_search: 'deserialization',
        dynamic_code_execution_pattern_search: 'dynamic_execution',
        insecure_transport_configuration: 'network_tls',
        dependency_vulnerability_analysis: 'dependency',
        project_structure: 'project_structure'
      };
      return categoryByCheck[issue.checkId] || 'configuration';
    };
    const getConfidence = (issue, category) =>
      issue.confidence || (category === 'dependency' ||
        category === 'configuration' || category === 'project_structure' ? 'High' : 'Medium');
    const getSeverityWeight = (severity, cvssScore) => {
      if (cvssScore !== null && cvssScore !== undefined && Number.isFinite(Number(cvssScore))) {
        const score = Number(cvssScore);
        if (score >= 9) return 10;
        if (score >= 7) return 6;
        if (score >= 4) return 3;
        if (score > 0) return 1;
      }
      return ({ critical: 10, high: 6, medium: 3, low: 1, unknown: 0.5 })[
        normalizeRiskLabel(severity)
      ] ?? 0.5;
    };
    const getConfidenceMultiplier = (confidence) =>
      ({ high: 1, medium: 0.75, low: 0.35 })[normalizeRiskLabel(confidence)] ?? 0.75;
    const getCategoryWeight = (category, relationship) => {
      if (category === 'dependency') return relationship === 'transitive' ? 0.65 : 1;
      return ({
        credentials: 1,
        injection: 1,
        deserialization: 1,
        dynamic_execution: 1,
        application: 1,
        dependency_direct: 1,
        dependency_transitive: 0.65,
        network_tls: 0.85,
        configuration: 0.5,
        project_structure: 0.5,
        docker: 0.5
      })[normalizeRiskLabel(category)] ?? 1;
    };
    const calculateExpectedRisk = (issues, coverageComplete) => {
      const candidates = issues.map((issue, index) => {
        const category = getCategory(issue);
        const confidence = getConfidence(issue, category);
        const cvssScore = issue.cvssScore !== undefined && issue.cvssScore !== null
          ? Number(issue.cvssScore)
          : issue.dependency?.cvssScore !== undefined && issue.dependency?.cvssScore !== null
            ? Number(issue.dependency.cvssScore)
            : null;
        const relationship = issue.dependency?.relationship || 'direct';
        const severityWeight = getSeverityWeight(issue.severity, cvssScore);
        const confidenceMultiplier = getConfidenceMultiplier(confidence);
        const categoryWeight = getCategoryWeight(category, relationship);
        const baseWeight = severityWeight * confidenceMultiplier * categoryWeight;
        const ruleId = issue.ruleId || (category === 'dependency' ? 'LUM-DEP-OSV' : undefined);
        const checkId = issue.checkId || 'static_analysis';
        return {
          index,
          issue,
          category,
          confidence,
          cvssScore,
          relationship,
          baseWeight,
          ruleId,
          checkId,
          fingerprint: issue.sinkIdentityStatus === 'unresolved'
            ? `unresolved:${index}`
            : issue.findingFingerprint,
          file: String(issue.file || issue.dependency?.manifest || '')
            .replace(/\\/g, '/').replace(/^\.\//, ''),
          line: Number.isInteger(issue.line) && issue.line > 0 ? issue.line : Number.MAX_SAFE_INTEGER,
          title: String(issue.title || 'Security finding'),
          evidence: String(issue.evidence || ''),
          advisory: String(issue.dependency?.advisoryId || issue.cveIds?.[0] || '')
        };
      });
      const severityRank = (severity) =>
        ({ critical: 5, high: 4, medium: 3, low: 2, unknown: 1 })[
          normalizeRiskLabel(severity)
        ] || 0;
      const confidenceRank = (confidence) =>
        ({ high: 3, medium: 2, low: 1 })[normalizeRiskLabel(confidence)] || 0;
      const dependencyRank = (relationship) =>
        relationship === 'direct' ? 2 : relationship === 'transitive' ? 1 : 0;
      candidates.sort((left, right) =>
        severityRank(right.issue.severity) - severityRank(left.issue.severity) ||
        confidenceRank(right.confidence) - confidenceRank(left.confidence) ||
        (Number.isFinite(right.cvssScore) ? right.cvssScore : -1) -
          (Number.isFinite(left.cvssScore) ? left.cvssScore : -1) ||
        (Math.abs(right.baseWeight - left.baseWeight) > 1e-9
          ? right.baseWeight - left.baseWeight
          : 0) ||
        compareText(left.category, right.category) ||
        dependencyRank(right.relationship) - dependencyRank(left.relationship) ||
        compareText(left.ruleId || left.checkId, right.ruleId || right.checkId) ||
        compareText(left.file, right.file) ||
        left.line - right.line ||
        compareText(left.title, right.title) ||
        compareText(left.evidence, right.evidence) ||
        compareText(left.advisory, right.advisory) ||
        compareText(left.fingerprint, right.fingerprint)
      );
      const ruleCounts = new Map();
      const contributions = new Array(issues.length);
      let rawTotalImpact = 0;
      for (const candidate of candidates) {
        const ruleKey = candidate.ruleId || candidate.checkId ||
          candidate.category || 'generic_rule';
        const occurrence = (ruleCounts.get(ruleKey) || 0) + 1;
        ruleCounts.set(ruleKey, occurrence);
        const effectiveWeight = candidate.baseWeight / (1 + 0.5 * (occurrence - 1));
        contributions[candidate.index] = Number(effectiveWeight.toFixed(2));
        candidate.contribution = effectiveWeight;
        rawTotalImpact += effectiveWeight;
      }
      if (contributions.some((weight) => !Number.isFinite(weight))) {
        throw new Error('Invalid static scan finding risk contribution');
      }
      for (let index = 0; index < issues.length; index += 1) {
        if (issues[index].impactWeight !== contributions[index]) {
          throw new Error('Inconsistent static scan finding risk contribution');
        }
      }

      const summary = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: issues.length };
      for (const issue of issues) summary[issue.severity.toLowerCase()] += 1;
      const totalImpact = Number(rawTotalImpact.toFixed(2));
      const score = Math.max(0, Math.min(100,
        Math.round(100 * (1 - Math.exp(-rawTotalImpact / 30))
      )));
      const securityScore = Math.max(0, Math.min(100, 100 - score));
      const level = !coverageComplete && score < 15
        ? 'Indeterminate'
        : score >= 90 ? 'Critical'
          : score >= 70 ? 'High'
            : score >= 40 ? 'Medium'
              : score >= 15 ? 'Low' : 'Minimal';
      let rationale;
      if (issues.length === 0) {
        rationale = coverageComplete
          ? 'No security findings were detected in any completed checks across all analyzed project files and manifests.'
          : 'No security findings were identified in the completed checks, but scan coverage is incomplete; overall project posture is indeterminate.';
      } else {
        const parts = ['critical', 'high', 'medium', 'low', 'unknown']
          .filter((severity) => summary[severity] > 0)
          .map((severity) => `${summary[severity]} ${severity[0].toUpperCase()}${severity.slice(1)}`);
        rationale = `Project risk is ${level} (score ${score}/100, security score ${securityScore}/100) based on ${parts.join(', ')} severity finding(s) with confidence and category weighting applied.`;
        if (!coverageComplete) {
          rationale += ' Analysis coverage is partial; additional risks may exist in uninspected scope.';
        }
      }
      const status = (issues.length === 0 && !coverageComplete) ||
        (!coverageComplete && securityScore >= 75)
        ? 'Needs Review'
        : securityScore >= 90 ? 'Excellent'
          : securityScore >= 75 ? 'Good'
            : securityScore >= 60 ? 'Needs Improvement' : 'Poor';
      return {
        score,
        level,
        securityScore,
        totalImpact,
        formula: 'R = 100 * (1 - exp(-totalImpact / 30))',
        calibrationConstant: 30,
        summary,
        rationale,
        status
      };
    };
    const coverageStates = ['completed', 'partial', 'skipped', 'unsupported', 'failed'];
    const unsupportedCheckIds = new Set([
      'owasp_top_10',
      'dynamic_vulnerability_testing',
      'exploit_verification'
    ]);
    const reportStatuses = ['Needs Review', 'Excellent', 'Good', 'Needs Improvement', 'Poor'];
    const riskLevels = ['Indeterminate', 'Critical', 'High', 'Medium', 'Low', 'Minimal'];
    const calibrationConstant = 30;
    if (!report || typeof report !== 'object' || Array.isArray(report) ||
        !Number.isSafeInteger(report.score) || report.score < 0 || report.score > 100 ||
        !reportStatuses.includes(report.status) ||
        report.schemaVersion !== undefined && report.schemaVersion !== '2.0.0' ||
        !Array.isArray(report.issues) || !report.scan || typeof report.scan !== 'object' ||
        report.findings !== undefined &&
          (!Array.isArray(report.findings) ||
            JSON.stringify(canonicalize(report.findings)) !==
              JSON.stringify(canonicalize(report.issues))) ||
        !['completed', 'partial'].includes(report.scan.status) ||
        !report.scan.coverage || typeof report.scan.coverage !== 'object' ||
        report.scan.coverage.status !== report.scan.status ||
        typeof report.scan.findingsDetected !== 'boolean' ||
        !Number.isSafeInteger(report.scan.findingCount) ||
        report.scan.findingCount !== report.issues.length ||
        report.scan.findingsDetected !== (report.issues.length > 0) ||
        !Array.isArray(report.scan.checks) || report.scan.checks.length === 0) {
      throw new Error('Invalid static scan report');
    }
    if (report.issues.some((issue) => !issue || typeof issue !== 'object' ||
        typeof issue.severity !== 'string' || typeof issue.title !== 'string' ||
        typeof issue.description !== 'string' ||
        !['Critical', 'High', 'Medium', 'Low', 'Unknown'].includes(issue.severity) ||
        typeof issue.category !== 'string' || !issue.category.trim() ||
        issue.category !== normalizeRiskLabel(issue.category) ||
        typeof issue.confidence !== 'string' ||
        !['High', 'Medium', 'Low'].includes(issue.confidence) ||
        typeof issue.findingFingerprint !== 'string' || !issue.findingFingerprint.trim() ||
        typeof issue.impactWeight !== 'number' || !Number.isFinite(issue.impactWeight) ||
        issue.impactWeight < 0 ||
        issue.cvssScore !== null && issue.cvssScore !== undefined &&
          (typeof issue.cvssScore !== 'number' || !Number.isFinite(issue.cvssScore) ||
            issue.cvssScore < 0 || issue.cvssScore > 10) ||
        issue.dependency !== undefined && issue.dependency !== null &&
          (!issue.dependency || typeof issue.dependency !== 'object' ||
            Array.isArray(issue.dependency) ||
            issue.dependency.relationship !== undefined &&
              !['direct', 'transitive'].includes(issue.dependency.relationship)))) {
      throw new Error('Invalid static scan finding');
    }
    const findingFingerprints = new Set();
    for (const issue of report.issues) {
      if (findingFingerprints.has(issue.findingFingerprint)) {
        throw new Error('Invalid static scan finding');
      }
      findingFingerprints.add(issue.findingFingerprint);
    }
    const checkIds = new Set();
    for (const check of report.scan.checks) {
      if (!check || typeof check !== 'object' || Array.isArray(check) ||
          typeof check.id !== 'string' || !check.id.trim() || checkIds.has(check.id) ||
          typeof check.name !== 'string' || typeof check.category !== 'string' ||
          typeof check.categoryName !== 'string' || !coverageStates.includes(check.status) ||
          unsupportedCheckIds.has(check.id) && check.status !== 'unsupported' ||
          typeof check.scope !== 'string' || typeof check.explanation !== 'string' ||
          !check.evidence || typeof check.evidence !== 'object' || Array.isArray(check.evidence) ||
          check.findingCount !== undefined &&
            (!Number.isSafeInteger(check.findingCount) || check.findingCount < 0) ||
          (check.status === 'completed'
            ? check.reason !== undefined
            : !check.reason || typeof check.reason.code !== 'string' ||
              typeof check.reason.message !== 'string')) {
        throw new Error('Invalid static scan coverage');
      }
      checkIds.add(check.id);
    }
    const coverageView = getCoverageView(report.scan);
    if (coverageView.metadataInconsistent || coverageView.metadataFallback) {
      throw new Error('Invalid static scan coverage');
    }
    const risk = report.risk;
    const riskFields = [
      'score',
      'level',
      'securityScore',
      'totalImpact',
      'formula',
      'calibrationConstant',
      'summary',
      'rationale'
    ];
    const expectedSummary = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unknown: 0,
      total: report.issues.length
    };
    for (const issue of report.issues) expectedSummary[issue.severity.toLowerCase()] += 1;
    const isMatchingSummary = (summary) => summary && typeof summary === 'object' &&
      !Array.isArray(summary) && Object.keys(summary).length === Object.keys(expectedSummary).length &&
      Object.entries(expectedSummary).every(([key, count]) =>
        Number.isSafeInteger(summary[key]) && summary[key] === count
      ) && Object.keys(summary).every((key) => Object.prototype.hasOwnProperty.call(expectedSummary, key));
    if (!risk || typeof risk !== 'object' || Array.isArray(risk) ||
        Object.keys(risk).length !== riskFields.length ||
        Object.keys(risk).some((key) => !riskFields.includes(key)) ||
        !Number.isSafeInteger(risk.score) || risk.score < 0 || risk.score > 100 ||
        !riskLevels.includes(risk.level) ||
        !Number.isSafeInteger(risk.securityScore) || risk.securityScore !== report.score ||
        risk.securityScore + risk.score !== 100 ||
        typeof risk.totalImpact !== 'number' || !Number.isFinite(risk.totalImpact) || risk.totalImpact < 0 ||
        risk.calibrationConstant !== calibrationConstant ||
        risk.formula !== `R = 100 * (1 - exp(-totalImpact / ${calibrationConstant}))` ||
        typeof risk.rationale !== 'string' || !risk.rationale.trim() ||
        !isMatchingSummary(risk.summary) ||
        report.summary !== undefined && !isMatchingSummary(report.summary)) {
      throw new Error('Invalid static scan risk');
    }
    const coverageComplete = coverageView.status === 'completed';
    const expectedRisk = calculateExpectedRisk(report.issues, coverageComplete);
    if (risk.score !== expectedRisk.score ||
        risk.level !== expectedRisk.level ||
        risk.securityScore !== expectedRisk.securityScore ||
        risk.totalImpact !== expectedRisk.totalImpact ||
        risk.formula !== expectedRisk.formula ||
        risk.calibrationConstant !== expectedRisk.calibrationConstant ||
        risk.rationale !== expectedRisk.rationale ||
        report.score !== expectedRisk.securityScore ||
        report.status !== expectedRisk.status) {
      throw new Error('Inconsistent static scan risk');
    }
    return coverageView;
  }

  function getSeverityRank(severity) {
    switch (String(severity || '').toLowerCase()) {
      case 'critical': return 5;
      case 'high': return 4;
      case 'medium': return 3;
      case 'low': return 2;
      case 'unknown': return 1;
      default: return 0;
    }
  }

  function getConfidenceRank(confidence) {
    switch (String(confidence || '').toLowerCase()) {
      case 'high': return 3;
      case 'medium': return 2;
      case 'low': return 1;
      default: return 0;
    }
  }

  function getDependencyRelationshipRank(dep) {
    if (!dep) return 0;
    if (dep.relationship === 'direct') return 2;
    if (dep.relationship === 'transitive') return 1;
    return 0;
  }

  function compareFindings(a, b) {
    const sevA = getSeverityRank(a.severity);
    const sevB = getSeverityRank(b.severity);
    if (sevA !== sevB) return sevB - sevA;

    const confA = getConfidenceRank(a.confidence);
    const confB = getConfidenceRank(b.confidence);
    if (confA !== confB) return confB - confA;

    const cvssA = Number.isFinite(Number(a.cvssScore)) ? Number(a.cvssScore) : -1;
    const cvssB = Number.isFinite(Number(b.cvssScore)) ? Number(b.cvssScore) : -1;
    if (cvssA !== cvssB) return cvssB - cvssA;

    const weightA = Number.isFinite(Number(a.impactWeight)) ? Number(a.impactWeight) : 0;
    const weightB = Number.isFinite(Number(b.impactWeight)) ? Number(b.impactWeight) : 0;
    if (weightA !== weightB) return weightB - weightA;

    const relA = getDependencyRelationshipRank(a.dependency);
    const relB = getDependencyRelationshipRank(b.dependency);
    if (relA !== relB) return relB - relA;

    const titleA = String(a.title || a.id || '');
    const titleB = String(b.title || b.id || '');
    const titleComp = titleA.localeCompare(titleB);
    if (titleComp !== 0) return titleComp;

    return String(a.id || '').localeCompare(String(b.id || ''));
  }

  function renderReport(report, reportId = null) {
    const reportSection = byId('report-section');
    state.report = null;
    state.reportId = null;
    reportSection.replaceChildren();
    reportSection.hidden = true;
    const coverage = validateStaticReport(report);
    const rawIssues = report.issues;
    const sortedIssues = [...rawIssues].sort(compareFindings);
    const scan = report.scan;
    const severityLevels = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
    const root = document.createElement('div');
    root.className = 'production-report';
    root.append(reportTextElement('h2', '', 'Static security analysis report'));
    const verifiedReportId = typeof reportId === 'string' ? reportId : null;
    if (verifiedReportId) {
      root.append(reportTextElement('p', 'report-id', `Report ID: ${verifiedReportId}`));
    }

    // --- Executive Security Summary ---
    const execSummary = document.createElement('section');
    execSummary.className = 'report-card executive-summary';
    execSummary.setAttribute('aria-label', 'Executive security summary');
    execSummary.append(reportTextElement('h3', 'section-title', 'Executive Security Summary'));

    const projectName = report.scan?.projectName || report.projectName || (state.selectedRepo?.full_name || state.selectedRepo?.name || 'Analyzed Project');
    const scanTimestamp = report.scan?.timestamp || report.timestamp || '';
    const scanDuration = report.scan?.durationMs ? `${report.scan.durationMs}ms` : (report.scan?.duration || '');

    const projectMeta = document.createElement('div');
    projectMeta.className = 'exec-project-meta';
    projectMeta.append(
      reportTextElement('p', 'exec-meta-item', `Project: ${projectName}`),
      reportTextElement('p', 'exec-meta-item', `Scan target: ${projectName}`)
    );
    if (scanTimestamp) {
      projectMeta.append(reportTextElement('p', 'exec-meta-item', `Scan date: ${scanTimestamp}`));
    }
    if (scanDuration) {
      projectMeta.append(reportTextElement('p', 'exec-meta-item', `Duration: ${scanDuration}`));
    }
    execSummary.append(projectMeta);

    // Three distinct cards keeping Risk, Scan Status, and Coverage separate
    const execGrid = document.createElement('div');
    execGrid.className = 'exec-grid';

    // 1. Risk & Posture Card
    const riskCard = document.createElement('div');
    riskCard.className = 'exec-metric-card risk-card';
    riskCard.append(reportTextElement('h4', 'exec-card-title', 'Risk Posture'));
    const scoreVal = Number.isFinite(Number(report.score)) ? report.score : 'N/A';
    riskCard.append(reportTextElement('p', 'exec-score-display', `Security Score: ${scoreVal}/100`));
    if (report.risk && typeof report.risk.level === 'string') {
      const riskScoreVal = report.risk.score !== undefined ? report.risk.score : (100 - (Number(report.score) || 0));
      riskCard.append(reportTextElement('p', `exec-risk-badge ${report.risk.level.toLowerCase()}`, `Risk: ${report.risk.level} (${riskScoreVal}/100)`));
    }
    if (typeof report.status === 'string' && report.status) {
      riskCard.append(reportTextElement('p', 'exec-posture-badge', `Posture: ${report.status}`));
    }
    execGrid.append(riskCard);

    // 2. Scan Completion Card
    const scanCard = document.createElement('div');
    scanCard.className = 'exec-metric-card scan-card';
    scanCard.append(reportTextElement('h4', 'exec-card-title', 'Scan Completion'));
    scanCard.append(reportTextElement(
      'p',
      `exec-status-badge ${coverage.status === 'completed' ? 'pass' : 'fail'}`,
      coverage.status === 'completed' ? 'Scan Status: Completed' : 'Scan Status: Partial'
    ));
    scanCard.append(reportTextElement(
      'p',
      'exec-findings-metric',
      `Unique findings: ${rawIssues.length}`
    ));
    const groupedOccurrences = rawIssues.reduce((total, issue) =>
      total + Math.max(1, Number.isSafeInteger(issue.occurrences) ? issue.occurrences : 1), 0);
    scanCard.append(reportTextElement(
      'p',
      'exec-occurrences-metric',
      `Grouped occurrences: ${groupedOccurrences}`
    ));
    execGrid.append(scanCard);

    // 3. Coverage Status Card
    const coverageCard = document.createElement('div');
    coverageCard.className = 'exec-metric-card coverage-card';
    coverageCard.append(reportTextElement('h4', 'exec-card-title', 'Analysis Coverage'));
    const completedChecks = coverage.counts.completed;
    const totalChecks = coverage.checkCount;
    coverageCard.append(reportTextElement(
      'p',
      `exec-coverage-badge ${coverage.status === 'completed' ? 'pass' : 'partial'}`,
      `Coverage Status: ${coverage.status === 'completed' ? 'Complete' : 'Partial'} (${completedChecks}/${totalChecks} checks completed)`
    ));
    const countsStr = `Completed: ${coverage.counts.completed}, Partial: ${coverage.counts.partial}, Skipped: ${coverage.counts.skipped}, Unsupported: ${coverage.counts.unsupported}, Failed: ${coverage.counts.failed}`;
    coverageCard.append(reportTextElement('p', 'exec-coverage-counts', countsStr));
    const inventory = coverage.inventory;
    if (inventory) {
      coverageCard.append(reportTextElement(
        'p',
        'exec-file-inventory',
        `Files inspected: ${inventory.filesInspected}; skipped: ${inventory.filesSkipped}; unreadable: ${inventory.unreadableFiles}; unsupported encodings: ${inventory.unsupportedEncodings}`
      ));
    }
    if (coverage.metadataFallback) {
      coverageCard.append(reportTextElement(
        'p',
        'coverage-fallback-note',
        'Coverage summary metadata is unavailable; totals are derived from the checks listed here.'
      ));
    }
    if (coverage.metadataInconsistent) {
      coverageCard.append(reportTextElement(
        'p',
        'coverage-warning',
        'Coverage summary metadata disagrees with the listed checks; displayed totals are derived from the check inventory.'
      ));
    }
    execGrid.append(coverageCard);

    execSummary.append(execGrid);

    // Severity Breakdown in Executive Summary
    const execBreakdown = document.createElement('div');
    execBreakdown.className = 'exec-severity-breakdown';
    execBreakdown.append(reportTextElement('h4', '', 'Severity Distribution:'));
    const severityBadges = document.createElement('div');
    severityBadges.className = 'severity-counts';
    for (const severity of severityLevels) {
      const count = rawIssues.filter((issue) => issue.severity.toLowerCase() === severity.toLowerCase()).length;
      if (count > 0 || severity !== 'Unknown') {
        const badge = reportTextElement('span', `severity-count ${severity.toLowerCase()}`, `${severity}: ${count}`);
        badge.setAttribute('role', 'status');
        badge.setAttribute('aria-label', `${count} ${severity} findings`);
        severityBadges.append(badge);
      }
    }
    const depIssues = rawIssues.filter((issue) => issue.category === 'dependency' || issue.dependency);
    severityBadges.append(reportTextElement('span', 'severity-count dependency-count', `Dependencies: ${depIssues.length}`));
    execBreakdown.append(severityBadges);
    execSummary.append(execBreakdown);

    // Executive Limitations (if present)
    if (Array.isArray(report.limitations) && report.limitations.length > 0) {
      const execLimits = document.createElement('div');
      execLimits.className = 'exec-limitations';
      execLimits.append(reportTextElement('strong', '', 'Key Analysis Limitations:'));
      const limitList = document.createElement('ul');
      limitList.className = 'limitations-list';
      for (const item of report.limitations) {
        limitList.append(reportTextElement('li', '', item));
      }
      execLimits.append(limitList);
      execSummary.append(execLimits);
    }

    root.append(execSummary);

    // Overview Header (preserved for UI backward-compatibility and visual score circle)
    const overview = document.createElement('div');
    overview.className = 'report-header';
    const scoreCircle = document.createElement('div');
    scoreCircle.className = 'score-circle';
    scoreCircle.append(
      reportTextElement('span', 'score-value', scoreVal),
      reportTextElement('span', 'score-label', 'Score')
    );
    const statusInfo = document.createElement('div');
    statusInfo.className = 'status-info';
    const badgesContainer = document.createElement('div');
    badgesContainer.className = 'badge-group';
    const statusBadge = reportTextElement(
      'span',
      `report-status ${coverage.status === 'completed' ? 'pass' : 'fail'}`,
      coverage.status === 'completed' ? 'Static checks completed' : 'Partial coverage'
    );
    badgesContainer.append(statusBadge);

    if (report.risk && typeof report.risk.level === 'string') {
      const riskBadge = reportTextElement(
        'span',
        `report-risk ${report.risk.level.toLowerCase()}`,
        `Risk: ${report.risk.level}`
      );
      badgesContainer.append(riskBadge);
    }

    if (typeof report.status === 'string' && report.status) {
      const postureBadge = reportTextElement(
        'span',
        'posture-status',
        `Posture: ${report.status}`
      );
      badgesContainer.append(postureBadge);
    }

    statusInfo.append(badgesContainer);
    statusInfo.append(reportTextElement(
      'p',
      'total-issues',
      `${rawIssues.length} finding${rawIssues.length === 1 ? '' : 's'} reported`
    ));

    const severityCounts = document.createElement('div');
    severityCounts.className = 'severity-counts';
    for (const severity of severityLevels) {
      const count = rawIssues.filter((issue) => issue.severity.toLowerCase() === severity.toLowerCase()).length;
      if (count > 0 || severity !== 'Unknown') {
        severityCounts.append(reportTextElement('span', 'severity-count', `${severity}: ${count}`));
      }
    }
    statusInfo.append(severityCounts);
    overview.append(scoreCircle, statusInfo);
    root.append(overview);

    const assessment = coverage.status === 'partial'
      ? rawIssues.length > 0
        ? 'Findings were reported, but coverage is incomplete. No findings in performed checks does not establish that the project is secure.'
        : 'Coverage is incomplete. No findings in performed checks does not establish that the project is secure.'
      : typeof scan.assessment === 'string'
        ? scan.assessment
        : 'No findings in checks performed does not establish that the project is secure.';
    root.append(reportTextElement('p', 'scan-assessment', assessment));

    if (report.risk && typeof report.risk.rationale === 'string') {
      const riskSection = document.createElement('section');
      riskSection.className = 'report-card';
      riskSection.append(reportTextElement('h3', '', 'Risk Prioritization'));
      riskSection.append(reportTextElement('p', '', report.risk.rationale));
      if (report.risk.formula) {
        riskSection.append(reportTextElement('p', 'issue-metadata', `Formula: ${report.risk.formula}`));
      }
      root.append(riskSection);
    }

    // --- Prioritized Findings Section ---
    if (sortedIssues.length > 0) {
      const issueSection = document.createElement('section');
      issueSection.className = 'report-card findings-section';
      issueSection.append(reportTextElement('h3', '', `Findings (${sortedIssues.length})`));
      const issueList = document.createElement('div');
      issueList.className = 'issues-list';

      for (const issue of sortedIssues) {
        const severity = severityLevels.find((level) =>
          level.toLowerCase() === issue.severity.toLowerCase()
        ) || 'other';

        const card = document.createElement('article');
        card.className = `issue-item ${severity.toLowerCase()}`;
        card.setAttribute('role', 'region');
        card.setAttribute('aria-label', `${issue.severity} finding: ${issue.title}`);

        const header = document.createElement('div');
        header.className = 'issue-header';
        header.append(
          reportTextElement('span', `issue-severity ${severity.toLowerCase()}`, `[${issue.severity}]`),
          reportTextElement('h4', 'issue-title', issue.title)
        );
        card.append(header, reportTextElement('p', 'issue-description', issue.description));

        // Key identification metadata
        if (issue.ruleId) card.append(reportTextElement('p', 'issue-metadata', `Rule: ${issue.ruleId}`));
        if (Array.isArray(issue.ruleIds) && issue.ruleIds.length > 1) {
          card.append(reportTextElement('p', 'issue-metadata', `Related rules: ${issue.ruleIds.join(', ')}`));
        }
        if (issue.checkId) card.append(reportTextElement('p', 'issue-metadata', `Check: ${issue.checkId}`));
        if (issue.category) card.append(reportTextElement('p', 'issue-metadata', `Category: ${issue.category}`));
        if (issue.cwe) {
          const cweIds = Array.isArray(issue.cwe) ? issue.cwe : [issue.cwe];
          if (cweIds.length > 0) card.append(reportTextElement('p', 'issue-metadata', `CWE: ${cweIds.join(', ')}`));
        }
        if (Array.isArray(issue.cveIds) && issue.cveIds.length > 0) {
          card.append(reportTextElement('p', 'issue-metadata', `CVE: ${issue.cveIds.join(', ')}`));
        }
        if (Array.isArray(issue.ghsaIds) && issue.ghsaIds.length > 0) {
          card.append(reportTextElement('p', 'issue-metadata', `GHSA: ${issue.ghsaIds.join(', ')}`));
        }
        if (issue.cvssScore !== null && issue.cvssScore !== undefined) {
          card.append(reportTextElement('p', 'issue-metadata', `CVSS: ${issue.cvssScore}${issue.cvssVector ? ` (${issue.cvssVector})` : ''}`));
        }
        if (issue.impactWeight !== undefined && issue.impactWeight !== null) {
          card.append(reportTextElement('p', 'issue-metadata', `Risk contribution: ${issue.impactWeight}`));
        }
        if (issue.dependency) {
          card.append(reportTextElement('p', 'issue-metadata', `Package: ${issue.dependency.package}@${issue.dependency.installedVersion} (${issue.dependency.ecosystem || 'npm'})`));
          if (issue.dependency.relationship) {
            card.append(reportTextElement('p', 'issue-metadata', `Relationship: ${issue.dependency.relationship}`));
          }
          if (issue.dependency.advisoryId) {
            card.append(reportTextElement('p', 'issue-metadata', `Advisory: ${issue.dependency.advisoryId}`));
          }
        }
        if (issue.fixedVersion) {
          card.append(reportTextElement('p', 'issue-metadata', `Fixed in: ${issue.fixedVersion}`));
        }
        if (issue.affectedVersionRange) {
          card.append(reportTextElement('p', 'issue-metadata', `Affected range: ${issue.affectedVersionRange}`));
        }
        if (issue.confidence) {
          card.append(reportTextElement('p', 'issue-metadata', `Confidence: ${issue.confidence}`));
        }
        if (issue.severityRationale) {
          card.append(reportTextElement('p', 'issue-metadata', `Severity rationale: ${issue.severityRationale}`));
        }
        if (issue.file) {
          card.append(reportTextElement('p', 'issue-metadata', `Location: ${issue.file}${issue.line ? `:${issue.line}` : ''}`));
        }
        if (Array.isArray(issue.locations) && issue.locations.length > 1) {
          card.append(reportTextElement(
            'p',
            'issue-metadata',
            `Additional occurrences: ${issue.locations.slice(1).map((location) =>
              `${location.file}:${location.line}`
            ).join(', ')} (${issue.occurrences} total)`
          ));
        }
        if (issue.evidence) {
          card.append(reportTextElement('p', 'issue-evidence', `Evidence: ${issue.evidence}`));
        }
        if (Array.isArray(issue.evidenceVariants) && issue.evidenceVariants.length > 1) {
          card.append(reportTextElement(
            'p',
            'issue-evidence',
            `Additional evidence: ${issue.evidenceVariants.slice(1).join('; ')}`
          ));
        }

        const remediationText = issue.remediation || issue.recommendation;
        if (remediationText) {
          const remediation = document.createElement('p');
          remediation.className = 'issue-recommendation';
          remediation.append(
            reportTextElement('strong', '', 'Remediation: '),
            document.createTextNode(String(remediationText))
          );
          card.append(remediation);
        }

        // Expandable Technical Details via Semantic <details><summary>
        const details = document.createElement('details');
        details.className = 'finding-details';
        const summary = document.createElement('summary');
        summary.className = 'finding-details-toggle';
        summary.append(reportTextElement('span', 'toggle-label', 'Technical Details & Evidence'));
        details.append(summary);

        const detailsContent = document.createElement('div');
        detailsContent.className = 'finding-details-content';

        if (issue.origin) {
          detailsContent.append(reportTextElement('p', 'detail-row', `Detection method: ${issue.origin}`));
        }
        if (issue.cvssVector) {
          detailsContent.append(reportTextElement('p', 'detail-row', `CVSS Vector: ${issue.cvssVector}`));
        }
        if (issue.affectedVersionRange || issue.fixedVersion) {
          detailsContent.append(reportTextElement('p', 'detail-row', `Versions: Affected [${issue.affectedVersionRange || 'N/A'}], Fixed in [${issue.fixedVersion || 'N/A'}]`));
        }
        if (issue.evidence) {
          const evidenceBox = document.createElement('div');
          evidenceBox.className = 'evidence-box';
          evidenceBox.append(reportTextElement('strong', 'evidence-label', 'Captured Evidence:'));
          const pre = document.createElement('pre');
          pre.className = 'issue-evidence-block';
          const code = document.createElement('code');
          code.textContent = String(issue.evidence);
          pre.append(code);
          evidenceBox.append(pre);
          detailsContent.append(evidenceBox);
        }
        if (remediationText) {
          detailsContent.append(reportTextElement('p', 'detail-row remediation-guidance', `Remediation guidance: ${remediationText}`));
        }

        details.append(detailsContent);
        card.append(details);

        issueList.append(card);
      }
      issueSection.append(issueList);
      root.append(issueSection);
    } else {
      root.append(reportTextElement(
        'p',
        coverage.status === 'completed' ? 'clean-result' : 'partial-result',
        coverage.status === 'completed'
          ? 'No findings were reported by the checks performed. This is not proof that the project is secure.'
          : 'No findings were reported by completed checks, but coverage is incomplete; this is not a clean result.'
      ));
    }

    // --- Dedicated Dependency Report Section ---
    const dependency = report.dependencyAnalysis;
    if (dependency && typeof dependency === 'object') {
      const dependencySection = document.createElement('section');
      dependencySection.className = 'report-card dependency-report';
      dependencySection.setAttribute('aria-label', 'Dependency vulnerability report');
      dependencySection.append(reportTextElement('h3', '', 'Dependency analysis'));

      const displayCount = (value) =>
        Number.isSafeInteger(value) && value >= 0 ? String(value) : 'Not reported';
      const dependencySummary = [
        ['Source', dependency.source || 'OSV'],
        ['Status', dependency.status || 'unknown'],
        ['Dependency declarations discovered', dependency.declarationsDiscoveredCount],
        ['Package versions resolved', dependency.packageVersionsResolvedCount ?? dependency.resolvedCount],
        ['Packages submitted to OSV', dependency.packagesSubmittedToOsvCount ?? dependency.submittedCount],
        ['Packages successfully inspected', dependency.packagesSuccessfullyInspectedCount ?? dependency.inspectedCount],
        ['Packages unresolved', dependency.packagesUnresolvedCount ?? dependency.unresolvedCount],
        ['Packages skipped', dependency.packagesSkippedCount ?? dependency.skippedCount],
        ['Advisories found', dependency.advisoriesFoundCount ?? dependency.advisoryCount]
      ];
      for (const [label, value] of dependencySummary) {
        const row = document.createElement('p');
        row.append(reportTextElement('strong', '', `${label}: `), document.createTextNode(
          label === 'Source' || label === 'Status' ? String(value) : displayCount(value)
        ));
        dependencySection.append(row);
      }
      if (dependency.reason) {
        dependencySection.append(reportTextElement('p', 'coverage-explanation', `Coverage note: ${dependency.reason}`));
      }

      // Explicit status note
      const submittedCount = dependency.packagesSubmittedToOsvCount ?? dependency.submittedCount;
      const inspectedCount = dependency.packagesSuccessfullyInspectedCount ?? dependency.inspectedCount;
      const unresolvedCount = dependency.packagesUnresolvedCount ?? dependency.unresolvedCount;
      const skippedCount = dependency.packagesSkippedCount ?? dependency.skippedCount;
      const advisoryCount = dependency.advisoriesFoundCount ?? dependency.advisoryCount;
      const isClean = dependency.status === 'completed' &&
        advisoryCount === 0 &&
        Number.isSafeInteger(submittedCount) &&
        Number.isSafeInteger(inspectedCount) &&
        submittedCount === inspectedCount &&
        unresolvedCount === 0 &&
        skippedCount === 0;
      const isPartial = dependency.status === 'partial';
      const isFailed = dependency.status === 'failed';
      let lookupNote;
      if (isClean) {
        lookupNote = 'Clean lookup: All inspected packages were successfully queried against the advisory database with 0 known vulnerabilities found.';
      } else if (isPartial) {
        lookupNote = `Partial lookup: Dependency vulnerability checks could not be fully completed (${dependency.reason || 'advisory query incomplete'}). Uninspected packages may exist.`;
      } else if (isFailed) {
        lookupNote = `Failed lookup: Dependency security verification failed (${dependency.reason || 'service error'}).`;
      } else {
        lookupNote = `Lookup status: ${dependency.status}. ${dependency.advisoryCount || 0} advisory findings recorded.`;
      }
      dependencySection.append(reportTextElement('p', `dependency-lookup-status ${isClean ? 'clean' : (isPartial ? 'partial' : 'note')}`, lookupNote));

      // Itemized vulnerable dependencies table / list
      const depVulnerabilities = sortedIssues.filter((i) => i.category === 'dependency' || i.dependency);
      if (depVulnerabilities.length > 0) {
        const depList = document.createElement('div');
        depList.className = 'dependency-vulnerability-list';
        depList.append(reportTextElement('h4', 'dep-list-title', `Vulnerable Dependencies (${depVulnerabilities.length}):`));

        for (const depFinding of depVulnerabilities) {
          const item = document.createElement('div');
          item.className = 'dep-vuln-item';
          const depObj = depFinding.dependency || {};
          const pkgName = depObj.package || depFinding.title;
          const instVer = depObj.installedVersion || 'unknown';
          const ecosystem = depObj.ecosystem || 'npm';
          const relationship = depObj.relationship || 'direct';
          const advisoryIds = (depFinding.cveIds?.length ? depFinding.cveIds.join(', ') : '') || depObj.advisoryId || 'Advisory';

          item.append(reportTextElement(
            'strong',
            'dep-pkg-heading',
            `${pkgName}@${instVer} (${ecosystem}) [${relationship}] — ${advisoryIds}`
          ));
          if (depFinding.cvssScore !== null && depFinding.cvssScore !== undefined) {
            item.append(reportTextElement('p', 'dep-meta', `CVSS: ${depFinding.cvssScore}${depFinding.cvssVector ? ` (${depFinding.cvssVector})` : ''}`));
          }
          if (depFinding.affectedVersionRange) {
            item.append(reportTextElement('p', 'dep-meta', `Affected: ${depFinding.affectedVersionRange}`));
          }
          if (depFinding.fixedVersion) {
            item.append(reportTextElement('p', 'dep-meta', `Fixed in: ${depFinding.fixedVersion}`));
          }
          const depRem = depFinding.remediation || depFinding.recommendation;
          if (depRem) {
            item.append(reportTextElement('p', 'dep-meta dep-remediation', `Remediation: ${depRem}`));
          }
          item.append(reportTextElement('p', 'dep-meta dep-lookup-verified', `Advisory lookup: Verified via ${dependency.source || 'OSV'}`));
          depList.append(item);
        }
        dependencySection.append(depList);
      }

      root.append(dependencySection);
    }

    // --- Analysis Limitations Section ---
    if (Array.isArray(report.limitations) && report.limitations.length > 0) {
      const limitationsSection = document.createElement('section');
      limitationsSection.className = 'report-card';
      limitationsSection.append(reportTextElement('h3', '', 'Analysis Limitations'));
      const limitList = document.createElement('ul');
      limitList.className = 'limitations-list';
      for (const item of report.limitations) {
        limitList.append(reportTextElement('li', '', item));
      }
      limitationsSection.append(limitList);
      root.append(limitationsSection);
    }

    // --- Check Coverage by Category Section ---
    const coverageSection = document.createElement('section');
    coverageSection.className = 'report-card coverage-section';
    coverageSection.setAttribute('aria-label', 'Check coverage by category');
    coverageSection.append(reportTextElement('h3', '', 'Check coverage by category'));
    coverageSection.append(reportTextElement(
      'p',
      'coverage-policy-note',
      'Coverage is evaluated independently from the risk score; a low risk score does not substitute for incomplete coverage.'
    ));

    const coverageCounts = document.createElement('div');
    coverageCounts.className = 'coverage-counts';
    for (const status of ['completed', 'partial', 'skipped', 'unsupported', 'failed']) {
      const count = coverage.counts[status];
      if (count > 0) {
        coverageCounts.append(reportTextElement('span', `coverage-count ${status}`, `${status}: ${count}`));
      }
    }
    coverageSection.append(coverageCounts);

    const coverageList = document.createElement('ul');
    coverageList.className = 'coverage-list';
    for (const category of coverage.categories) {
      const item = document.createElement('li');
      item.className = `coverage-category ${category.status}`;
      item.append(reportTextElement(
        'strong',
        'coverage-name',
        `${category.name} — ${category.status}${category.findingCount ? ` (${category.findingCount} finding${category.findingCount === 1 ? '' : 's'})` : ''}`
      ));
      const categoryChecks = document.createElement('ul');
      categoryChecks.className = 'coverage-category-checks';
      for (const check of category.checks) {
        const checkItem = document.createElement('li');
        checkItem.className = `coverage-item ${check.status}`;
        checkItem.append(
          reportTextElement('strong', 'coverage-check-name', `${check.name} — ${check.status}`),
          reportTextElement('span', 'coverage-scope', check.scope),
          reportTextElement('span', 'coverage-explanation', check.explanation)
        );
        const evidence = Object.entries(check.evidence)
          .map(([key, value]) => `${key}: ${formatCoverageEvidence(value)}`)
          .join(', ');
        if (evidence) checkItem.append(reportTextElement('span', 'coverage-evidence', `Coverage evidence: ${evidence}`));
        if (check.reason) {
          checkItem.append(reportTextElement('span', 'coverage-reason', `Reason (${check.reason.code}): ${check.reason.message}`));
        }
        categoryChecks.append(checkItem);
      }
      item.append(categoryChecks);
      coverageList.append(item);
    }
    coverageSection.append(coverageList);
    root.append(coverageSection);

    reportSection.replaceChildren(root);
    reportSection.hidden = false;
    state.report = report;
    state.reportId = verifiedReportId;
  }

  async function uploadStaticZip(file) {
    if (!file || !/\.zip$/i.test(file.name)) {
      showError('Select a supported .zip archive.');
      return;
    }
    if (file.size > 100 * 1024 * 1024) {
      showError('The ZIP archive exceeds the 100 MB upload limit.');
      return;
    }

    state.uploading = true;
    state.report = null;
    byId('scan-upload').disabled = true;
    byId('scan-upload-progress').hidden = false;
    byId('report-section').replaceChildren();
    byId('report-section').hidden = true;
    byId('scan-progress-message').textContent = `Uploading and analyzing ${file.name} statically…`;
    showError('');

    let session;
    try {
      await ensureBrowserSession();
      session = await requestJSON('/api/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      if (!session || typeof session.sessionId !== 'string' || typeof session.sessionToken !== 'string') {
        throw new Error('The server did not issue a valid scan capability.');
      }

      beginSession(session);
      updatePipeline('UPLOADING', 5);
      const form = new FormData();
      form.append('file', file, file.name);
      const result = await requestJSON('/api/upload', {
        method: 'POST',
        headers: {
          'X-Luminicent-Session-Id': session.sessionId,
          'X-Luminicent-Session-Token': session.sessionToken
        },
        body: form
      });
      if (!result || result.success !== true || result.sessionId !== session.sessionId) {
        throw new Error('The server did not confirm a completed scan.');
      }
      if (typeof result.reportId !== 'string') {
        throw new Error('The server did not return a persisted report identifier.');
      }
      renderReport(result.report, result.reportId);
      state.scanRequestPending = false;
      state.sessionToken = null;
      updatePipeline('FINISHED', 100);
      showError('');
      void loadPreviousReports();
    } catch (error) {
      state.scanRequestPending = false;
      state.report = null;
      byId('report-section').hidden = true;
      let cleanupFailed = false;
      if (session?.sessionId && session?.sessionToken && state.csrfToken) {
        try {
          await requestJSON('/api/cleanup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(session)
          });
        } catch (cleanupError) {
          cleanupFailed = cleanupError.status !== 404;
        }
      }
      state.sessionToken = null;
      if (error.status === 401) {
        state.user = null;
        state.csrfToken = null;
        setAuthenticationStatus('Sign-in required');
      }
      updatePipeline('ERROR', state.progress);
      const message = error.status === undefined && /report|capability|confirm/.test(error.message || '')
        ? error.message
        : explainRequestError(error);
      showError(cleanupFailed ? `${message} The scan session cleanup request also failed.` : message);
    } finally {
      state.uploading = false;
      byId('scan-upload').disabled = false;
      byId('scan-upload-progress').hidden = true;
    }
  }

  async function stopDeployment() {
    if (!state.sessionId || state.status === 'STOPPING') return;
    state.stopRequested = true;
    updatePipeline('STOPPING', state.progress);
    try {
      await requestJSON('/api/cleanup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: state.sessionId,
          sessionToken: state.sessionToken
        }),
      });
      state.sessionToken = null;
      updatePipeline('CANCELLED', state.progress);
    } catch (error) {
      updatePipeline('ERROR', state.progress);
      showError(explainRequestError(error));
    }
  }

  async function loadPreviousReports() {
    const status = byId('saved-report-status');
    const list = byId('saved-report-list');
    const refresh = byId('saved-report-refresh');
    status.textContent = 'Loading saved reports…';
    list.replaceChildren();
    refresh.disabled = true;
    try {
      await ensureBrowserSession();
      const result = await requestJSON('/api/reports?limit=20&offset=0');
      if (!Array.isArray(result.reports) || !Number.isSafeInteger(result.total) ||
          result.total < result.reports.length) {
        throw new Error('The saved report list is unavailable.');
      }
      if (result.reports.length === 0) {
        status.textContent = 'No saved reports are available.';
        return;
      }
      status.textContent = `${result.total} saved report${result.total === 1 ? '' : 's'}.`;
      for (const report of result.reports) {
        if (!report || typeof report.reportId !== 'string' ||
            !['upload', 'github'].includes(report.source) ||
            typeof report.createdAt !== 'string' || typeof report.expiresAt !== 'string') {
          throw new Error('The saved report list is malformed.');
        }
        const item = document.createElement('article');
        item.className = 'saved-report-item';
        const details = document.createElement('div');
        details.append(
          reportTextElement(
            'strong',
            'saved-report-name',
            report.displayName || (report.source === 'github' ? 'GitHub repository scan' : 'ZIP scan')
          ),
          reportTextElement(
            'p',
            'saved-report-meta',
            `${report.source} · ${report.createdAt} · expires ${report.expiresAt}`
          )
        );
        const actions = document.createElement('div');
        actions.className = 'saved-report-actions';
        for (const [action, label] of [['view', 'View report'], ['delete', 'Delete']]) {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = action === 'view' ? 'submit-btn secondary-action' : 'delete-report-btn';
          button.textContent = label;
          button.dataset.reportId = report.reportId;
          button.dataset.reportAction = action;
          actions.append(button);
        }
        item.append(details, actions);
        list.append(item);
      }
    } catch (error) {
      if (error.status === 401) {
        state.report = null;
        state.reportId = null;
        byId('report-section').replaceChildren();
        byId('report-section').hidden = true;
      }
      status.textContent = error.status === 401
        ? 'Sign in with GitHub to view saved reports.'
        : explainRequestError(error);
    } finally {
      refresh.disabled = false;
    }
  }

  async function loadSavedReport(reportId) {
    const status = byId('saved-report-status');
    status.textContent = 'Loading report…';
    state.report = null;
    state.reportId = null;
    byId('report-section').replaceChildren();
    byId('report-section').hidden = true;
    try {
      await ensureBrowserSession();
      const result = await requestJSON(`/api/reports/${encodeURIComponent(reportId)}`);
      if (result.reportId !== reportId || !result.report || typeof result.report !== 'object') {
        throw new Error('The saved report could not be verified.');
      }
      renderReport(result.report, result.reportId);
      status.textContent = `Loaded saved report ${result.reportId}.`;
    } catch (error) {
      if (error.status === 401) {
        state.report = null;
        state.reportId = null;
        byId('report-section').replaceChildren();
        byId('report-section').hidden = true;
      }
      status.textContent = error.status === 404
        ? 'This report is missing or has expired.'
        : error.status === 401
          ? 'Sign in with GitHub to retrieve saved reports.'
          : explainRequestError(error);
    }
  }

  async function deleteSavedReport(reportId) {
    const status = byId('saved-report-status');
    status.textContent = 'Deleting report…';
    try {
      await ensureBrowserSession();
      await requestJSON(`/api/reports/${encodeURIComponent(reportId)}`, {
        method: 'DELETE'
      });
      if (state.reportId === reportId) {
        state.report = null;
        state.reportId = null;
        byId('report-section').replaceChildren();
        byId('report-section').hidden = true;
      }
      status.textContent = 'Report deleted.';
      await loadPreviousReports();
    } catch (error) {
      status.textContent = error.status === 404
        ? 'This report is missing or has expired.'
        : explainRequestError(error);
    }
  }

  function initialize() {
    void loadApplicationStatus();
    document.querySelectorAll('.source-btn').forEach((button) => button.addEventListener('click', () => setSource(button.dataset.source)));
    const dropZone = byId('drop-zone');
    const zipInput = byId('zip-file');
    const selectedFile = byId('selected-file');
    zipInput.addEventListener('change', () => {
      const file = zipInput.files?.[0];
      selectedFile.textContent = file ? file.name : 'No ZIP selected.';
      showError('');
    });
    byId('upload-form').addEventListener('submit', (event) => {
      event.preventDefault();
      void uploadStaticZip(zipInput.files?.[0]);
    });
    dropZone.addEventListener('dragover', (event) => {
      event.preventDefault();
      dropZone.classList.add('dragging');
    });
    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragging'));
    dropZone.addEventListener('drop', (event) => {
      event.preventDefault();
      dropZone.classList.remove('dragging');
      const file = event.dataTransfer?.files?.[0];
      if (!file) {
        showError('No ZIP archive was selected.');
        return;
      }
      selectedFile.textContent = file.name;
      void uploadStaticZip(file);
    });
    byId('repo-search').addEventListener('input', renderRepositories);
    byId('repo-refresh').addEventListener('click', loadRepositories);
    byId('repo-list').addEventListener('click', (event) => {
      const button = event.target.closest('[data-repo-index]');
      if (button) selectRepository(Number(button.dataset.repoIndex));
    });
    byId('branch-select').addEventListener('change', (event) => {
      state.selectedBranch = event.target.value;
      byId('deploy-repo').disabled = !state.selectedBranch;
    });
    byId('deploy-repo').addEventListener('click', () => { void scanGithubRepository(); });
    byId('saved-report-refresh').addEventListener('click', () => { void loadPreviousReports(); });
    byId('saved-report-list').addEventListener('click', (event) => {
      const button = event.target.closest('[data-report-action]');
      if (!button || typeof button.dataset.reportId !== 'string') return;
      if (button.dataset.reportAction === 'view') {
        void loadSavedReport(button.dataset.reportId);
      } else if (button.dataset.reportAction === 'delete') {
        void deleteSavedReport(button.dataset.reportId);
      }
    });
    byId('github-logout').addEventListener('click', async () => {
      try {
        await requestJSON('/api/github/logout', { method: 'POST' });
      } catch (error) {
        showError(explainRequestError(error), 'github-error');
        return;
      }
      state.socket?.disconnect();
      state.socket = null;
      state.user = null;
      setAuthenticationStatus('Signed out');
      state.csrfToken = null;
      state.sessionToken = null;
      state.sessionId = null;
      state.report = null;
      state.reportId = null;
      state.repos = [];
      state.selectedRepo = null;
      state.branches = [];
      state.githubLoaded = true;
      byId('report-section').replaceChildren();
      byId('report-section').hidden = true;
      byId('saved-report-list').replaceChildren();
      byId('saved-report-status').textContent = 'Sign in to browse saved reports.';
      byId('selected-repo-panel').hidden = true;
      setGithubLoading(false);
    });
    byId('github-error-close').addEventListener('click', () => showError('', 'github-error'));
    byId('stop-deployment').addEventListener('click', stopDeployment);

    const params = new URLSearchParams(window.location.search);
    const githubMessage = params.get('github_error');
    const source = params.has('github_status') || githubMessage ? 'github' : 'upload';
    setSource(source);
    if (githubMessage) showError(githubMessage, 'github-error');
    if (params.has('github_status') || githubMessage) window.history.replaceState({}, document.title, window.location.pathname);
  }

  document.addEventListener('DOMContentLoaded', initialize, { once: true });
})();
'use strict';

(() => {
  // This console does not grant control. Its only network operations are
  // authenticated GETs to the same three paths admitted by the P0 interlock.
  const READ_ONLY_PATHS = new Set(['/health', '/version', '/health/vnc']);
  const REQUEST_TIMEOUT_MS = 10000;
  const MAX_RESPONSE_BYTES = 1024 * 1024;
  const el = (id) => document.getElementById(id);
  let apiToken = '';
  let generation = 0;
  let checking = false;
  let connected = false;
  let inspecting = false;
  const controllers = new Set();

  // Remove credentials saved by historical versions. Never write credentials
  // to storage, a URL, a cookie, a log, or a DOM status message.
  try { localStorage.removeItem('winbot_api_token'); } catch (_) { /* storage disabled */ }
  try { sessionStorage.removeItem('winbot_api_token'); } catch (_) { /* storage disabled */ }

  class ReadFailure extends Error {
    constructor(kind, message) { super(message); this.kind = kind; }
  }

  function setMessage(id, message, severity = '') {
    const target = el(id);
    target.textContent = message;
    target.className = `message ${severity}`.trim();
  }

  function setBadge(id, text, state = '') {
    const target = el(id);
    target.textContent = text;
    target.dataset.state = state;
  }

  function updateControls() {
    const hasToken = Boolean(apiToken);
    el('connect').disabled = checking;
    el('api-token').disabled = checking;
    el('connection-form').setAttribute('aria-busy', String(checking));
    el('refresh').disabled = !hasToken || checking;
    el('disconnect').disabled = !hasToken;
    el('api-path').disabled = !connected || inspecting;
    el('inspect').disabled = !connected || inspecting;
    el('diagnostic-form').setAttribute('aria-busy', String(inspecting));
  }

  function cancelAndForget() {
    generation += 1;
    for (const controller of controllers) controller.abort();
    controllers.clear();
    apiToken = '';
    connected = false;
    checking = false;
    inspecting = false;
    el('api-token').value = '';
    el('connection-form').hidden = false;
    updateControls();
  }

  function clearObservation() {
    el('hostname').textContent = 'Not observed';
    el('os-version').textContent = 'Not observed';
    el('uptime').textContent = 'Not observed';
    el('observation').textContent = 'Connect to inspect';
    el('last-checked').textContent = 'No check completed';
    setBadge('health-badge', 'Unknown');
    el('api-response').textContent = 'No response requested.';
    setMessage('diagnostic-status', 'Connect before running a diagnostic.');
  }

  function disconnect() {
    cancelAndForget();
    clearObservation();
    setBadge('connection-badge', 'Disconnected', 'disconnected');
    setMessage('connection-message', 'Disconnected. The API token and displayed observations have been cleared.');
    el('api-token').focus();
  }

  async function readBoundedObject(response) {
    const length = response.headers.get('content-length');
    if (length && Number(length) > MAX_RESPONSE_BYTES) {
      throw new ReadFailure('invalid', 'The endpoint returned an oversized response.');
    }
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_RESPONSE_BYTES) {
          throw new ReadFailure('invalid', 'The endpoint returned an oversized response.');
        }
        chunks.push(value);
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    let data;
    try {
      data = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    } catch (_) {
      throw new ReadFailure('invalid', 'The endpoint returned invalid JSON.');
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new ReadFailure('invalid', 'The endpoint did not return a JSON object.');
    }
    return data;
  }

  async function readOnly(path, expectedGeneration) {
    // Check the literal string before URL normalization. No query, encoded
    // path, external origin, method selection, or redirect can carry the key.
    if (typeof path !== 'string' || !READ_ONLY_PATHS.has(path)) {
      throw new ReadFailure('denied', 'This endpoint is not available in the read-only console.');
    }
    const target = new URL(path, window.location.origin);
    if (target.origin !== window.location.origin || !['http:', 'https:'].includes(target.protocol)) {
      throw new ReadFailure('denied', 'Only this WinBot instance can receive an API token.');
    }
    if (!apiToken || expectedGeneration !== generation) {
      throw new ReadFailure('stale', 'The connection has changed.');
    }
    const controller = new AbortController();
    controllers.add(controller);
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(target.href, {
        method: 'GET',
        headers: {'X-API-Key': apiToken, 'Accept': 'application/json'},
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        signal: controller.signal,
      });
      if (expectedGeneration !== generation) throw new ReadFailure('stale', 'The connection has changed.');
      if (response.status === 401) throw new ReadFailure('unauthorized', 'The API token was rejected. Enter the token configured for this instance.');
      if (response.status === 403) throw new ReadFailure('denied', 'This diagnostic endpoint is unavailable in this build.');
      if (!response.ok) throw new ReadFailure('http', `The API returned HTTP ${response.status}. No successful result was received.`);
      const result = await readBoundedObject(response);
      if (expectedGeneration !== generation) throw new ReadFailure('stale', 'The connection has changed.');
      return result;
    } catch (error) {
      if (error instanceof ReadFailure) throw error;
      if (controller.signal.aborted) throw new ReadFailure('timeout', 'The request timed out or was cancelled.');
      throw new ReadFailure('network', 'The API could not be reached. Check the connection and retry. Redirects are not followed.');
    } finally {
      clearTimeout(timeout);
      controllers.delete(controller);
    }
  }

  function validateHealth(data) {
    if (!['ok', 'degraded'].includes(data.status)
        || typeof data.hostname !== 'string' || !data.hostname.trim() || data.hostname.length > 255
        || typeof data.os !== 'string' || !data.os.trim() || data.os.length > 512
        || !Number.isSafeInteger(data.uptime_seconds) || data.uptime_seconds < 0) {
      throw new ReadFailure('invalid', 'The API responded, but its health summary is invalid. Connection readiness is unknown.');
    }
    return data;
  }

  function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return `${days ? `${days}d ` : ''}${hours}h ${minutes}m`;
  }

  function renderHealth(data) {
    const degraded = data.status === 'degraded';
    const now = new Date().toLocaleTimeString();
    el('hostname').textContent = data.hostname;
    el('os-version').textContent = data.os;
    el('uptime').textContent = formatUptime(data.uptime_seconds);
    el('observation').textContent = `Observed at ${now}`;
    el('last-checked').textContent = `Last checked ${now}`;
    setBadge('health-badge', degraded ? 'Degraded' : 'Healthy', data.status);
    setBadge('connection-badge', 'Connected', 'connected');
    setMessage('connection-message', degraded
      ? 'Connected. WinBot reports missing or degraded tools; desktop control remains unavailable.'
      : 'Connected. The API health check passed; desktop control remains unavailable.', degraded ? 'warning' : 'success');
    el('connection-form').hidden = true;
  }

  function connectionFailure(error) {
    connected = false;
    setBadge('health-badge', 'Unknown');
    el('observation').textContent = 'Latest check failed';
    if (error.kind === 'unauthorized') {
      cancelAndForget();
      clearObservation();
      setBadge('connection-badge', 'Token rejected', 'unauthorized');
      setMessage('connection-message', error.message, 'error');
      el('api-token').focus();
    } else {
      setBadge('connection-badge', error.kind === 'invalid' ? 'Invalid response' : 'Unavailable', 'error');
      setMessage('connection-message', error.message, 'error');
    }
    updateControls();
  }

  async function checkConnection() {
    if (!apiToken || checking) return;
    const current = generation;
    checking = true;
    updateControls();
    setBadge('connection-badge', 'Checking', 'checking');
    setMessage('connection-message', 'Checking the authenticated health endpoint…');
    try {
      const health = validateHealth(await readOnly('/health', current));
      if (current !== generation) return;
      connected = true;
      renderHealth(health);
      setMessage('diagnostic-status', 'Choose an endpoint to inspect its response.');
    } catch (error) {
      if (current !== generation || error.kind === 'stale') return;
      connectionFailure(error);
    } finally {
      if (current === generation) { checking = false; updateControls(); }
    }
  }

  el('connection-origin').textContent = window.location.origin;
  el('connection-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const token = el('api-token').value.trim();
    if (!token) { setMessage('connection-message', 'Enter an API token.', 'error'); return; }
    cancelAndForget();
    clearObservation();
    apiToken = token;
    checkConnection();
  });
  el('disconnect').addEventListener('click', disconnect);
  el('refresh').addEventListener('click', checkConnection);
  el('diagnostic-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!connected || inspecting) return;
    const current = generation;
    inspecting = true;
    updateControls();
    setMessage('diagnostic-status', 'Reading the selected endpoint…');
    try {
      const path = el('api-path').value;
      const data = await readOnly(path, current);
      if (path === '/health') validateHealth(data);
      if (current !== generation) return;
      el('api-response').textContent = JSON.stringify(data, null, 2);
      setMessage('diagnostic-status', `GET ${path} completed.`, 'success');
    } catch (error) {
      if (current !== generation || error.kind === 'stale') return;
      el('api-response').textContent = 'No successful result was received.';
      setMessage('diagnostic-status', error.message, 'error');
      if (error.kind === 'unauthorized') connectionFailure(error);
    } finally {
      if (current === generation) { inspecting = false; updateControls(); }
    }
  });

  setInterval(() => {
    if (apiToken && document.visibilityState === 'visible') checkConnection();
  }, 30000);
  window.addEventListener('pagehide', () => {
    cancelAndForget();
    clearObservation();
    setBadge('connection-badge', 'Disconnected', 'disconnected');
    setMessage('connection-message', 'Enter your API token to check the connection.');
  });
  updateControls();
})();

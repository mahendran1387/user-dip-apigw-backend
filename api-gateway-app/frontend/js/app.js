/* ══════════════════════════════════════════════════════════
   API Gateway Console — App Logic v4 (C2B + B2B + AI Agent)
   ══════════════════════════════════════════════════════════ */

const IDP_URL = 'http://localhost:3001';
const GATEWAY_URL = 'http://localhost:3002';
const MCP_URL = 'http://localhost:3004';

let accessToken = null;
let tokenPayload = null;
let countdownInterval = null;
let currentFlowMode = 'c2b'; // 'c2b', 'b2b', or 'agent'

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

// ══════════════════════════════════════════════════════════════
// FLOW MODE TOGGLE
// ══════════════════════════════════════════════════════════════

function setFlowMode(mode) {
  currentFlowMode = mode;

  // Toggle buttons
  $('#flowModeC2B').className = 'flow-mode-btn' + (mode === 'c2b' ? ' active' : '');
  $('#flowModeB2B').className = 'flow-mode-btn' + (mode === 'b2b' ? ' b2b-active' : '');
  $('#flowModeAgent').className = 'flow-mode-btn' + (mode === 'agent' ? ' agent-active' : '');

  // Toggle pipeline visibility
  $('#flowPipelineC2B').style.display = mode === 'c2b' ? 'flex' : 'none';
  $('#flowPipelineB2B').style.display = mode === 'b2b' ? 'flex' : 'none';
  $('#flowPipelineAgent').style.display = mode === 'agent' ? 'flex' : 'none';

  // Toggle chat section
  const chatSection = $('#agentChatSection');
  const apiSection = document.querySelector('.api-section');
  if (chatSection) chatSection.style.display = mode === 'agent' ? 'block' : 'none';
  if (apiSection) apiSection.style.display = mode === 'agent' ? 'none' : 'block';

  // Update section header
  if (mode === 'c2b') {
    $('#flowTitle').textContent = '🔄 Live Request Flow — C2B (User-Initiated)';
    $('#flowDesc').textContent = 'User authenticates with the IdP, gets a JWT, then calls APIs through the Gateway. The Gateway validates the JWT, attaches its own machine token, and proxies to the Backend.';
  } else if (mode === 'b2b') {
    $('#flowTitle').textContent = '🔄 Live Request Flow — B2B (System-Initiated)';
    $('#flowDesc').textContent = 'System-to-system flow. No user JWT — the Gateway uses its client_credentials machine token directly to call the Backend. Simulates inter-service communication.';
  } else {
    $('#flowTitle').textContent = '🔄 Live Request Flow — AI Agent (MCP + Token Exchange)';
    $('#flowDesc').textContent = 'User sends a natural language query to the AI Agent. The MCP Server parses intent, exchanges the user\'s JWT for a delegated token (RFC 8693), then calls the Gateway. Both identities (user + agent) are embedded in the token.';
  }

  resetFlow();
}

// ══════════════════════════════════════════════════════════════
// AUTH
// ══════════════════════════════════════════════════════════════

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = $('#username').value.trim();
  const password = $('#password').value.trim();
  const btn = $('#loginBtn');
  const error = $('#loginError');

  btn.querySelector('.btn-text').textContent = 'Authenticating with IdP...';
  btn.disabled = true;
  error.style.display = 'none';

  try {
    const res = await fetch(`${IDP_URL}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Authentication failed');

    accessToken = data.access_token;
    tokenPayload = data.user;
    displayToken(accessToken);

    $('#loginScreen').style.display = 'none';
    $('#dashboard').style.display = 'block';
    $('#userName').textContent = data.user.username;
    $('#userAvatar').textContent = data.user.username[0].toUpperCase();
    $('#userRole').textContent = data.user.roles.join(', ');

    await animateLoginFlow();
  } catch (err) {
    error.textContent = err.message;
    error.style.display = 'block';
  } finally {
    btn.querySelector('.btn-text').textContent = 'Sign In with Identity Provider';
    btn.disabled = false;
  }
});

$('#logoutBtn').addEventListener('click', () => {
  accessToken = null;
  tokenPayload = null;
  if (countdownInterval) clearInterval(countdownInterval);
  $('#dashboard').style.display = 'none';
  $('#loginScreen').style.display = 'flex';
  $('#username').value = '';
  $('#password').value = '';
  currentFlowMode = 'c2b';
  setFlowMode('c2b');
  resetFlow();
});

// ══════════════════════════════════════════════════════════════
// TOKEN DISPLAY
// ══════════════════════════════════════════════════════════════

function displayToken(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return;

  const header = JSON.parse(atob(parts[0]));
  const payload = JSON.parse(atob(parts[1]));

  $('#tokenRaw').innerHTML =
    '<span style="color:#f472b6">' + parts[0] + '</span>' +
    '<span style="color:#666">.</span>' +
    '<span style="color:#a78bfa">' + parts[1] + '</span>' +
    '<span style="color:#666">.</span>' +
    '<span style="color:#6ee7b7">' + parts[2] + '</span>';

  $('#tokenHeader').textContent = JSON.stringify(header, null, 2);
  $('#tokenPayload').textContent = JSON.stringify(payload, null, 2);
  $('#tokenSignature').textContent = parts[2];

  const iat = new Date(payload.iat * 1000);
  const exp = new Date(payload.exp * 1000);
  $('#tokenIssuedAt').textContent = iat.toLocaleString();
  $('#tokenExpiresAt').textContent = exp.toLocaleString();
  $('#tokenIssuer').textContent = payload.iss;
  $('#tokenAudience').textContent = payload.aud;
  $('#tokenAlgorithm').textContent = header.alg + ' (kid: ' + header.kid + ')';

  if (countdownInterval) clearInterval(countdownInterval);
  countdownInterval = setInterval(() => {
    const remaining = Math.max(0, Math.floor((exp - Date.now()) / 1000));
    const mins = Math.floor(remaining / 60);
    const secs = remaining % 60;
    const el = $('#tokenCountdown');
    el.textContent = `${mins}m ${secs}s`;
    if (remaining <= 300 && remaining > 0) el.style.color = 'var(--warning)';
    if (remaining <= 0) { el.textContent = 'EXPIRED'; el.style.color = 'var(--error)'; clearInterval(countdownInterval); }
  }, 1000);
}

function toggleTokenSection() {
  const body = $('#tokenBody');
  const toggle = $('#tokenToggle');
  const visible = body.style.display !== 'none';
  body.style.display = visible ? 'none' : 'block';
  toggle.textContent = visible ? '▼' : '▲';
  toggle.classList.toggle('open', !visible);
}

// ══════════════════════════════════════════════════════════════
// FLOW VISUALIZATION
// ══════════════════════════════════════════════════════════════

function resetFlow() {
  // Reset C2B pipeline
  ['flowBrowser', 'flowIdP', 'flowGateway', 'flowBackend'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-node';
  });
  ['flowArrow1', 'flowArrow2', 'flowArrow3'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-arrow';
  });
  const c2bD = { flowBrowserDetail: 'Ready', flowIdPDetail: 'Waiting', flowGatewayDetail: 'Waiting', flowBackendDetail: 'Waiting' };
  Object.entries(c2bD).forEach(([id, val]) => { const el = $(`#${id}`); if (el) el.textContent = val; });
  ['flowArrow1Label', 'flowArrow2Label', 'flowArrow3Label'].forEach(id => { const el = $(`#${id}`); if (el) el.textContent = ''; });

  // Reset B2B pipeline
  ['b2bSystem', 'b2bIdP', 'b2bGateway', 'b2bBackend'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-node';
  });
  ['b2bArrow1', 'b2bArrow2', 'b2bArrow3'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-arrow';
  });
  const b2bD = { b2bSystemDetail: 'Ready', b2bIdPDetail: 'Waiting', b2bGatewayDetail: 'Waiting', b2bBackendDetail: 'Waiting' };
  Object.entries(b2bD).forEach(([id, val]) => { const el = $(`#${id}`); if (el) el.textContent = val; });
  ['b2bArrow1Label', 'b2bArrow2Label', 'b2bArrow3Label'].forEach(id => { const el = $(`#${id}`); if (el) el.textContent = ''; });

  // Reset Agent pipeline
  ['agentUser', 'agentMCP', 'agentIdP', 'agentGateway', 'agentBackend'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-node';
  });
  ['agentArrow1', 'agentArrow2', 'agentArrow3', 'agentArrow4'].forEach(id => {
    const el = $(`#${id}`); if (el) el.className = 'flow-arrow';
  });
  const agD = { agentUserDetail: 'Ready', agentMCPDetail: 'Waiting', agentIdPDetail: 'Waiting', agentGatewayDetail: 'Waiting', agentBackendDetail: 'Waiting' };
  Object.entries(agD).forEach(([id, val]) => { const el = $(`#${id}`); if (el) el.textContent = val; });
  ['agentArrow1Label', 'agentArrow2Label', 'agentArrow3Label', 'agentArrow4Label'].forEach(id => { const el = $(`#${id}`); if (el) el.textContent = ''; });

  $('#flowStatus').innerHTML = '<span class="flow-status-text">Idle — Select an API below and click Fetch to see the flow animate</span>';
  $('#flowLog').innerHTML = '';
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function logFlowStep(type, msg) {
  const time = new Date().toLocaleTimeString();
  const div = document.createElement('div');
  div.className = 'flow-log-entry ' + type;
  div.innerHTML = `<span class="flow-log-time">${time}</span>${msg}`;
  $('#flowLog').prepend(div);
}

async function animateLoginFlow() {
  resetFlow();
  logFlowStep('info', '🌐 Browser: Sending POST /auth/login to Identity Provider');
  $('#flowBrowser').classList.add('active');
  $('#flowBrowserDetail').textContent = 'POST /auth/login';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 1: Browser sends credentials to IdP</span>';
  await sleep(400);
  $('#flowArrow1').classList.add('active'); $('#flowArrow1Label').textContent = 'credentials';
  logFlowStep('info', '→ Sending {username, password} to IdP at localhost:3001');
  await sleep(400);
  $('#flowIdP').classList.add('active'); $('#flowIdPDetail').textContent = 'Validating...';
  logFlowStep('info', '🔐 IdP: Validating credentials against user database');
  await sleep(500);
  logFlowStep('pass', '🔐 IdP: ✅ Credentials valid → Signing JWT with RS256 private key');
  $('#flowIdP').classList.remove('active'); $('#flowIdP').classList.add('success');
  $('#flowIdPDetail').textContent = '✅ Token signed';
  $('#flowArrow1').classList.remove('active'); $('#flowArrow1').classList.add('success');
  $('#flowArrow1Label').textContent = 'JWT Token';
  await sleep(300);
  logFlowStep('pass', '🌐 Browser: ✅ JWT received & stored → Ready to call APIs');
  $('#flowBrowser').classList.remove('active'); $('#flowBrowser').classList.add('success');
  $('#flowBrowserDetail').textContent = '✅ Token stored';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">✅ Auth complete — JWT received. Use C2B, B2B, or AI Agent mode to call APIs.</span>';
}

// ── C2B Flow Animation ──────────────────────────────────
async function animateC2BFlow(method, path, success = true) {
  resetFlow();
  logFlowStep('info', `🌐 Browser: ${method} ${path} with Authorization: Bearer <token>`);
  $('#flowBrowser').classList.add('active'); $('#flowBrowserDetail').textContent = `${method} ${path.substring(0, 18)}`;
  $('#flowStatus').innerHTML = `<span class="flow-status-text">🔄 C2B Step 1: Browser → Gateway with user JWT</span>`;
  await sleep(250);
  $('#flowArrow2').classList.add('active'); $('#flowArrow2Label').textContent = 'Bearer JWT';
  await sleep(250);
  $('#flowGateway').classList.add('active'); $('#flowGatewayDetail').textContent = 'Validating JWT...';
  logFlowStep('info', '🚪 Gateway: Validating user JWT via JWKS');
  await sleep(200);
  $('#flowArrow1').classList.add('active'); $('#flowArrow1Label').textContent = 'GET JWKS';
  $('#flowIdP').classList.add('active'); $('#flowIdPDetail').textContent = 'JWKS lookup';
  await sleep(300);
  logFlowStep('pass', '🔐 IdP: ✅ Public key returned');
  $('#flowIdP').classList.remove('active'); $('#flowIdP').classList.add('success');
  $('#flowIdPDetail').textContent = '✅ Key returned';
  $('#flowArrow1').classList.remove('active'); $('#flowArrow1').classList.add('success');
  await sleep(200);
  if (!success) {
    logFlowStep('fail', '🚪 Gateway: ❌ JWT validation FAILED');
    $('#flowGateway').classList.remove('active'); $('#flowGateway').classList.add('error');
    $('#flowBrowser').classList.remove('active'); $('#flowBrowser').classList.add('error');
    return;
  }
  logFlowStep('pass', '🚪 Gateway: ✅ JWT valid — attaching machine token');
  $('#flowGateway').classList.remove('active'); $('#flowGateway').classList.add('success');
  $('#flowGatewayDetail').textContent = '✅ JWT valid';
  await sleep(200);
  $('#flowArrow3').classList.add('active'); $('#flowArrow3Label').textContent = '🤖 machine JWT';
  logFlowStep('info', '⚙️ Backend: Verifying machine token via JWKS');
  $('#flowBackend').classList.add('active'); $('#flowBackendDetail').textContent = 'Verifying...';
  await sleep(300);
  logFlowStep('pass', '⚙️ Backend: ✅ 200 OK');
  $('#flowBackend').classList.remove('active'); $('#flowBackend').classList.add('success');
  $('#flowBackendDetail').textContent = '✅ 200 OK';
  $('#flowArrow3').classList.remove('active'); $('#flowArrow3').classList.add('success');
  $('#flowArrow2').classList.remove('active'); $('#flowArrow2').classList.add('success');
  $('#flowBrowser').classList.remove('active'); $('#flowBrowser').classList.add('success');
  $('#flowBrowserDetail').textContent = '✅ Data received';
  $('#flowStatus').innerHTML = `<span class="flow-status-text">✅ C2B Complete — ${method} ${path} → 200 OK</span>`;
}

// ── B2B Flow Animation ──────────────────────────────────
async function animateB2BFlow(method, path, success = true) {
  resetFlow();
  logFlowStep('info', `🤖 System: B2B ${method} /b2b${path} (no user JWT)`);
  $('#b2bSystem').classList.add('active'); $('#b2bSystemDetail').textContent = 'Requesting...';
  await sleep(300);
  $('#b2bArrow1').classList.add('active'); $('#b2bArrow1Label').textContent = 'client_creds';
  $('#b2bIdP').classList.add('active'); $('#b2bIdPDetail').textContent = 'Validating...';
  await sleep(400);
  logFlowStep('pass', '🔐 IdP: ✅ Machine JWT issued');
  $('#b2bIdP').classList.remove('active'); $('#b2bIdP').classList.add('success');
  $('#b2bIdPDetail').textContent = '✅ Token issued';
  $('#b2bArrow1').classList.remove('active'); $('#b2bArrow1').classList.add('success');
  $('#b2bArrow1Label').textContent = 'machine JWT';
  await sleep(250);
  $('#b2bSystem').classList.remove('active'); $('#b2bSystem').classList.add('success');
  $('#b2bArrow2').classList.add('active'); $('#b2bArrow2Label').textContent = 'machine JWT';
  $('#b2bGateway').classList.add('active');
  logFlowStep('pass', '🚪 Gateway: ✅ B2B route — no user JWT needed');
  await sleep(300);
  $('#b2bGateway').classList.remove('active'); $('#b2bGateway').classList.add('success');
  $('#b2bGatewayDetail').textContent = '✅ B2B routed';
  $('#b2bArrow2').classList.remove('active'); $('#b2bArrow2').classList.add('success');
  $('#b2bArrow3').classList.add('active'); $('#b2bArrow3Label').textContent = '🤖 machine JWT';
  $('#b2bBackend').classList.add('active'); $('#b2bBackendDetail').textContent = 'Verifying...';
  await sleep(300);
  logFlowStep('pass', '⚙️ Backend: ✅ 200 OK');
  $('#b2bBackend').classList.remove('active'); $('#b2bBackend').classList.add('success');
  $('#b2bBackendDetail').textContent = '✅ 200 OK';
  $('#b2bArrow3').classList.remove('active'); $('#b2bArrow3').classList.add('success');
  $('#flowStatus').innerHTML = `<span class="flow-status-text">✅ B2B Complete — ${method} ${path} → 200 OK</span>`;
}

// ── AI Agent Flow Animation ─────────────────────────────
async function animateAgentFlow(message, steps) {
  resetFlow();

  // Step 1: User → MCP
  logFlowStep('info', `👤 User: "${message}"`);
  $('#agentUser').classList.add('active');
  $('#agentUserDetail').textContent = 'Sending query';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Agent Step 1: User sends natural language query to AI Agent</span>';
  await sleep(300);

  $('#agentArrow1').classList.add('active');
  $('#agentArrow1Label').textContent = 'NL query + JWT';
  await sleep(200);

  // Step 2: MCP parses intent
  $('#agentMCP').classList.add('active');
  $('#agentMCPDetail').textContent = 'Parsing intent...';
  logFlowStep('info', '🤖 MCP Server: Parsing natural language intent');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Agent Step 2: MCP Server parses intent → maps to API tool</span>';
  await sleep(400);

  const intentStep = steps?.find(s => s.step === 1);
  if (intentStep) {
    logFlowStep('pass', `🤖 MCP: ✅ ${intentStep.detail}`);
  }
  $('#agentMCPDetail').textContent = '✅ Intent matched';
  await sleep(200);

  // Step 3: MCP → IdP Token Exchange
  $('#agentArrow2').classList.add('active');
  $('#agentArrow2Label').textContent = 'token exchange';
  $('#agentIdP').classList.add('active');
  $('#agentIdPDetail').textContent = 'Exchanging...';
  logFlowStep('info', '🔐 IdP: RFC 8693 Token Exchange — user JWT → delegated JWT');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Agent Step 3: IdP Token Exchange — embedding BOTH identities in one JWT</span>';
  await sleep(500);

  const tokenStep = steps?.find(s => s.step === 2);
  if (tokenStep) {
    logFlowStep('pass', `🔐 IdP: ✅ ${tokenStep.detail}`);
  }
  $('#agentIdP').classList.remove('active');
  $('#agentIdP').classList.add('success');
  $('#agentIdPDetail').textContent = '✅ Delegated JWT';
  $('#agentArrow2').classList.remove('active');
  $('#agentArrow2').classList.add('success');
  $('#agentArrow2Label').textContent = 'delegated JWT';
  await sleep(200);

  // Step 4: MCP → Gateway
  $('#agentArrow3').classList.add('active');
  $('#agentArrow3Label').textContent = 'Bearer delegated';
  $('#agentGateway').classList.add('active');
  $('#agentGatewayDetail').textContent = 'Validating...';
  logFlowStep('info', '🚪 Gateway: Validating delegated JWT (contains user + agent identity)');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Agent Step 4: Gateway validates the delegated JWT via JWKS</span>';
  await sleep(400);

  logFlowStep('pass', '🚪 Gateway: ✅ Delegated JWT valid — user identity + agent identity both present');
  $('#agentGateway').classList.remove('active');
  $('#agentGateway').classList.add('success');
  $('#agentGatewayDetail').textContent = '✅ Token valid';
  $('#agentArrow3').classList.remove('active');
  $('#agentArrow3').classList.add('success');
  await sleep(200);

  // Step 5: Gateway → Backend
  $('#agentArrow4').classList.add('active');
  $('#agentArrow4Label').textContent = '🤖 machine JWT';
  $('#agentBackend').classList.add('active');
  $('#agentBackendDetail').textContent = 'Processing...';
  logFlowStep('info', '⚙️ Backend: Processing request (authenticated via delegated token)');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Agent Step 5: Backend processes + returns data</span>';
  await sleep(350);

  logFlowStep('pass', '⚙️ Backend: ✅ 200 OK — Data returned to MCP Server');
  $('#agentBackend').classList.remove('active');
  $('#agentBackend').classList.add('success');
  $('#agentBackendDetail').textContent = '✅ 200 OK';
  $('#agentArrow4').classList.remove('active');
  $('#agentArrow4').classList.add('success');
  await sleep(200);

  // Complete
  $('#agentMCP').classList.remove('active');
  $('#agentMCP').classList.add('success');
  $('#agentMCPDetail').textContent = '✅ Response sent';
  $('#agentUser').classList.remove('active');
  $('#agentUser').classList.add('success');
  $('#agentUserDetail').textContent = '✅ Answer received';
  $('#agentArrow1').classList.remove('active');
  $('#agentArrow1').classList.add('success');
  $('#agentArrow1Label').textContent = 'formatted answer';

  logFlowStep('pass', '👤 User: ✅ AI Agent delivered the answer (User → MCP [token exchange] → Gateway → Backend)');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">✅ AI Agent Flow Complete — Token Exchange secured both user + agent identities</span>';
}

// ══════════════════════════════════════════════════════════════
// AI AGENT CHAT
// ══════════════════════════════════════════════════════════════

async function sendAgentChat() {
  const input = $('#chatInput');
  const message = input.value.trim();
  if (!message) return;
  input.value = '';

  const messages = $('#chatMessages');

  // User bubble
  const userBubble = document.createElement('div');
  userBubble.className = 'chat-bubble user';
  userBubble.innerHTML = `<div class="chat-bubble-name">👤 You</div><div class="chat-bubble-text">${escapeHtml(message)}</div>`;
  messages.appendChild(userBubble);

  // Typing indicator
  const typingBubble = document.createElement('div');
  typingBubble.className = 'chat-bubble typing';
  typingBubble.innerHTML = '<div class="chat-bubble-name">🤖 AI Agent</div><div class="typing-dots"><span></span><span></span><span></span></div>';
  messages.appendChild(typingBubble);
  messages.scrollTop = messages.scrollHeight;

  try {
    // Animate + call MCP in parallel
    const chatPromise = fetch(`${MCP_URL}/agent/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, caller_token: accessToken }),
    });

    const animPromise = animateAgentFlow(message, null);

    const res = await chatPromise;
    const data = await res.json();

    // Wait for animation to catch up
    await animPromise;

    // Re-animate with real step data
    if (data.steps) await animateAgentFlow(message, data.steps);

    // Remove typing indicator
    typingBubble.remove();

    // Agent response bubble
    const agentBubble = document.createElement('div');
    agentBubble.className = 'chat-bubble agent';
    let stepsHTML = '';
    if (data.steps && data.steps.length > 0) {
      stepsHTML = '<div class="chat-bubble-steps">' +
        data.steps.map(s => {
          const icon = s.status === 'done' ? '✅' : s.status === 'error' ? '❌' : s.status === 'skipped' ? '⏭️' : '🔄';
          return `<div class="chat-step"><span class="chat-step-icon">${icon}</span><span class="chat-step-name">${s.name}</span><span class="chat-step-status ${s.status === 'error' ? 'error' : ''}">${s.detail || ''}</span></div>`;
        }).join('') + '</div>';
    }
    const latencyInfo = data.totalLatency ? `<div style="font-size:0.72rem;color:var(--text-muted);margin-top:8px">⏱️ ${data.totalLatency}ms total${data.tokenExchange ? ' • Token Exchange: ✅' : ''}</div>` : '';

    agentBubble.innerHTML = `<div class="chat-bubble-name">🤖 AI Agent</div><div class="chat-bubble-text">${formatMarkdown(data.response || 'No response')}</div>${stepsHTML}${latencyInfo}`;
    messages.appendChild(agentBubble);
    messages.scrollTop = messages.scrollHeight;

  } catch (err) {
    typingBubble.remove();
    const errorBubble = document.createElement('div');
    errorBubble.className = 'chat-bubble agent';
    errorBubble.innerHTML = `<div class="chat-bubble-name">🤖 AI Agent</div><div class="chat-bubble-text" style="color:var(--error)">❌ Error: ${err.message}. Is the MCP Server running on port 3004?</div>`;
    messages.appendChild(errorBubble);
    messages.scrollTop = messages.scrollHeight;
  }
}

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function formatMarkdown(text) {
  return text
    .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
    .replace(/\n/g, '<br>');
}

// ══════════════════════════════════════════════════════════════
// API CALLS (C2B / B2B — unchanged)
// ══════════════════════════════════════════════════════════════

async function apiCallC2B(method, path) {
  const startTime = Date.now();
  const flowPromise = animateC2BFlow(method, path);
  try {
    const res = await fetch(`${GATEWAY_URL}${path}`, { method, headers: { 'Authorization': `Bearer ${accessToken}`, 'Content-Type': 'application/json' } });
    const data = await res.json();
    await flowPromise;
    showResponseMeta(method, path, res, Date.now() - startTime);
    $('#responseBody').textContent = JSON.stringify(data, null, 2);
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    return data;
  } catch (err) {
    if (!err.message.includes('HTTP')) await animateC2BFlow(method, path, false);
    throw err;
  }
}

async function apiCallB2B(method, path) {
  const startTime = Date.now();
  const flowPromise = animateB2BFlow(method, path);
  try {
    const res = await fetch(`${GATEWAY_URL}/b2b${path}`, { method, headers: { 'Content-Type': 'application/json' } });
    const data = await res.json();
    await flowPromise;
    showResponseMeta(method, '/b2b' + path, res, Date.now() - startTime);
    $('#responseBody').textContent = JSON.stringify(data, null, 2);
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    return data;
  } catch (err) {
    if (!err.message.includes('HTTP')) await animateB2BFlow(method, path, false);
    throw err;
  }
}

async function apiCall(method, path) {
  if (currentFlowMode === 'b2b') return apiCallB2B(method, path);
  return apiCallC2B(method, path);
}

function showResponseMeta(method, path, res, elapsed) {
  $('#responseMeta').style.display = 'flex';
  $('#responseMethod').textContent = method;
  $('#responseUrl').textContent = path;
  $('#responseStatus').textContent = res.status;
  $('#responseStatus').className = `meta-status s${res.status}`;
  $('#responseTime').textContent = `${elapsed}ms`;
  const flowType = res.headers.get('x-flow-type');
  const flowLabel = flowType === 'b2b' ? '🏢 B2B' : flowType === 'ai-agent' ? '🤖 Agent' : '👤 C2B';
  $('#responseGateway').textContent = '✅ Gateway Validated • ' + flowLabel;
}

function switchTab(tab) {
  $$('.api-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  $$('.api-panel').forEach(p => p.classList.toggle('active', p.id === `panel-${tab}`));
}

// ── Fines ────────────────────────────────────────────────
async function fetchFines() {
  const content = $('#finesContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Loading fines...</div>';
  try {
    const data = await apiCall('GET', '/api/fines');
    const fines = data.data;
    content.innerHTML = `<div style="overflow-x:auto"><table class="fines-table"><thead><tr><th>ID</th><th>Plate</th><th>Type</th><th>Description</th><th>Amount</th><th>Date</th><th>Location</th><th>Status</th></tr></thead><tbody>${fines.map(f => `<tr><td style="font-family:var(--mono);font-size:0.78rem;color:var(--text-muted)">${f.id}</td><td style="font-weight:700">${f.plateNumber}</td><td>${f.type}</td><td style="color:var(--text-secondary);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${f.description}">${f.description}</td><td class="fine-amount">${f.amount} ${f.currency}</td><td style="color:var(--text-secondary)">${f.date}</td><td style="color:var(--text-muted);font-size:0.78rem">${f.location}</td><td><span class="status-badge status-${f.status.toLowerCase().replace(/\\s+/g, '-')}">${f.status}</span></td></tr>`).join('')}</tbody></table></div>`;
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

// ── Gold ─────────────────────────────────────────────────
async function fetchGold(karat) {
  $$('.gold-tab').forEach(t => t.classList.remove('active'));
  if (event?.target) event.target.classList.add('active');
  const content = $('#goldContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Fetching gold prices...</div>';
  try {
    const data = await apiCall('GET', `/api/gold/${karat}`);
    content.innerHTML = renderGoldCard(data.data);
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

async function fetchGoldAll() {
  $$('.gold-tab').forEach(t => t.classList.remove('active'));
  if (event?.target) event.target.classList.add('active');
  const content = $('#goldContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Fetching all prices...</div>';
  try {
    const [d24, d22, d18] = await Promise.all([
      apiCall('GET', '/api/gold/24k'), apiCall('GET', '/api/gold/22k'), apiCall('GET', '/api/gold/18k'),
    ]);
    content.innerHTML = `<div class="gold-grid">${[d24.data, d22.data, d18.data].map(renderGoldCard).join('')}</div>`;
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

function renderGoldCard(g) {
  return `<div class="gold-card"><div class="gold-karat"><span class="gold-karat-label">${g.karat}</span><span class="gold-purity">Purity: ${g.purity}</span></div><div class="gold-price">${g.pricePerGram.AED} AED</div><div class="gold-price-label">per gram (${g.pricePerGram.USD} USD)</div><div class="gold-details"><div class="gold-detail-item"><span class="gold-detail-label">Per Ounce</span><span class="gold-detail-value">${g.pricePerOunce.AED} AED</span></div><div class="gold-detail-item"><span class="gold-detail-label">Per Kg</span><span class="gold-detail-value">${g.pricePerKg.AED} AED</span></div><div class="gold-detail-item"><span class="gold-detail-label">Trend</span><span class="gold-detail-value">${g.trend}</span></div><div class="gold-detail-item"><span class="gold-detail-label">Market</span><span class="gold-detail-value">${g.market}</span></div><div class="gold-detail-item"><span class="gold-detail-label">Updated</span><span class="gold-detail-value">${new Date(g.lastUpdated).toLocaleTimeString()}</span></div></div></div>`;
}

// ── Weather ──────────────────────────────────────────────
async function fetchWeather(country) {
  $$('.btn-country').forEach(b => b.classList.toggle('active', b.dataset.country === country));
  const content = $('#weatherContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Fetching weather...</div>';
  try {
    const data = await apiCall('GET', `/api/weather/${country}`);
    const cities = data.data;
    content.innerHTML = `<p style="margin-bottom:14px;font-size:0.88rem;font-weight:700">${data.country} — ${cities.length} cities</p><div class="weather-grid">${cities.map(c => `<div class="weather-card"><div class="weather-icon">${c.icon}</div><div class="weather-city">${c.city}</div><div class="weather-condition">${c.condition}</div><div class="weather-temp">${c.temp}°C</div><div class="weather-details"><div><span>Feels like</span><span class="weather-detail-value">${c.feelsLike}°C</span></div><div><span>Humidity</span><span class="weather-detail-value">${c.humidity}%</span></div><div><span>Wind</span><span class="weather-detail-value">${c.wind}</span></div><div><span>UV Index</span><span class="weather-detail-value">${c.uvIndex}</span></div></div></div>`).join('')}</div>`;
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

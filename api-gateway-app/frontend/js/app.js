/* ══════════════════════════════════════════════════════════
   API Gateway Console — App Logic v2 (Educational)
   ══════════════════════════════════════════════════════════ */

const IDP_URL = 'http://localhost:3001';
const GATEWAY_URL = 'http://localhost:3002';

let accessToken = null;
let tokenPayload = null;
let countdownInterval = null;

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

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
  resetFlow();
});

// ══════════════════════════════════════════════════════════════
// TOKEN DISPLAY (Split into 3 parts)
// ══════════════════════════════════════════════════════════════

function displayToken(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return;

  const header = JSON.parse(atob(parts[0]));
  const payload = JSON.parse(atob(parts[1]));

  // Color-coded raw parts
  $('#tokenRaw').innerHTML =
    '<span style="color:#f472b6">' + parts[0] + '</span>' +
    '<span style="color:#666">.</span>' +
    '<span style="color:#a78bfa">' + parts[1] + '</span>' +
    '<span style="color:#666">.</span>' +
    '<span style="color:#6ee7b7">' + parts[2] + '</span>';

  $('#tokenHeader').textContent = JSON.stringify(header, null, 2);
  $('#tokenPayload').textContent = JSON.stringify(payload, null, 2);
  $('#tokenSignature').textContent = parts[2];

  // Validity details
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
  ['flowBrowser', 'flowIdP', 'flowGateway', 'flowBackend'].forEach(id => {
    $(`#${id}`).className = 'flow-node';
  });
  ['flowArrow1', 'flowArrow2', 'flowArrow3'].forEach(id => {
    $(`#${id}`).className = 'flow-arrow';
  });
  $('#flowBrowserDetail').textContent = 'Ready';
  $('#flowIdPDetail').textContent = 'Waiting';
  $('#flowGatewayDetail').textContent = 'Waiting';
  $('#flowBackendDetail').textContent = 'Waiting';
  $('#flowArrow1Label').textContent = '';
  $('#flowArrow2Label').textContent = '';
  $('#flowArrow3Label').textContent = '';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">Idle</span>';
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
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 1: Browser sends credentials to IdP (POST /auth/login)</span>';
  await sleep(400);

  $('#flowArrow1').classList.add('active');
  $('#flowArrow1Label').textContent = 'credentials';
  logFlowStep('info', '→ Sending {username, password} to IdP at localhost:3001');
  await sleep(400);

  $('#flowIdP').classList.add('active');
  $('#flowIdPDetail').textContent = 'Validating...';
  logFlowStep('info', '🔐 IdP: Validating credentials against user database');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 2: IdP validates credentials & generates JWT</span>';
  await sleep(500);

  logFlowStep('pass', '🔐 IdP: ✅ Credentials valid → Signing JWT with RS256 private key');
  $('#flowIdP').classList.remove('active');
  $('#flowIdP').classList.add('success');
  $('#flowIdPDetail').textContent = '✅ Token signed';
  $('#flowArrow1').classList.remove('active');
  $('#flowArrow1').classList.add('success');
  $('#flowArrow1Label').textContent = 'JWT Token';
  await sleep(300);

  logFlowStep('pass', '🌐 Browser: ✅ JWT received & stored → Ready to call APIs');
  $('#flowBrowser').classList.remove('active');
  $('#flowBrowser').classList.add('success');
  $('#flowBrowserDetail').textContent = '✅ Token stored';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">✅ Authentication complete — JWT received. Now call an API to see the full Gateway flow!</span>';
}

async function animateApiFlow(method, path, success = true) {
  resetFlow();

  const shortPath = path.length > 20 ? path.substring(0, 20) + '…' : path;

  // Step 1: Browser sends request
  logFlowStep('info', `🌐 Browser: ${method} ${path} with Authorization: Bearer <token>`);
  $('#flowBrowser').classList.add('active');
  $('#flowBrowserDetail').textContent = `${method} ${shortPath}`;
  $('#flowStatus').innerHTML = `<span class="flow-status-text">🔄 Step 1: Browser sends ${method} ${path} with Bearer token to API Gateway</span>`;
  await sleep(300);

  // Step 2: Request hits Gateway
  $('#flowArrow2').classList.add('active');
  $('#flowArrow2Label').textContent = 'Bearer token';
  logFlowStep('info', '→ Request hits API Gateway at localhost:3002');
  await sleep(300);

  // Step 3: Gateway extracts token
  $('#flowGateway').classList.add('active');
  $('#flowGatewayDetail').textContent = 'Extracting JWT...';
  logFlowStep('info', '🚪 Gateway: Extracting JWT from Authorization header');
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 2: Gateway extracts Bearer token from Authorization header</span>';
  await sleep(200);

  // Step 4: Gateway reaches to IdP for JWKS
  logFlowStep('info', '🚪 Gateway: Fetching JWKS from IdP at /.well-known/jwks.json');
  $('#flowGatewayDetail').textContent = 'Fetching JWKS...';
  $('#flowArrow1').classList.add('active');
  $('#flowArrow1Label').textContent = 'GET JWKS';
  $('#flowIdP').classList.add('active');
  $('#flowIdPDetail').textContent = 'JWKS lookup';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 3: Gateway fetches IdP\'s public key (JWKS) to verify token signature</span>';
  await sleep(400);

  // Step 5: JWKS returned
  logFlowStep('pass', '🔐 IdP: ✅ Returned public key (kid: idp-key-1, alg: RS256)');
  $('#flowIdP').classList.remove('active');
  $('#flowIdP').classList.add('success');
  $('#flowIdPDetail').textContent = '✅ Key returned';
  $('#flowArrow1').classList.remove('active');
  $('#flowArrow1').classList.add('success');
  $('#flowArrow1Label').textContent = 'RSA pub key';
  await sleep(200);

  // Step 6: Gateway verifies signature
  logFlowStep('info', '🚪 Gateway: Verifying RS256 signature matches public key');
  $('#flowGatewayDetail').textContent = 'Verifying sig...';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 4: Gateway verifies JWT signature using RSA public key</span>';
  await sleep(200);

  if (!success) {
    logFlowStep('fail', '🚪 Gateway: ❌ Token validation FAILED → Returning 401 Unauthorized');
    $('#flowGateway').classList.remove('active');
    $('#flowGateway').classList.add('error');
    $('#flowGatewayDetail').textContent = '❌ 401 Rejected';
    $('#flowBrowser').classList.remove('active');
    $('#flowBrowser').classList.add('error');
    $('#flowBrowserDetail').textContent = '❌ Rejected';
    $('#flowStatus').innerHTML = '<span class="flow-status-text">❌ Token validation failed — Gateway returned 401 Unauthorized</span>';
    return;
  }

  // Step 7: Validation passes
  logFlowStep('pass', '🚪 Gateway: ✅ Signature valid, issuer matches, audience matches, not expired');
  $('#flowGateway').classList.remove('active');
  $('#flowGateway').classList.add('success');
  $('#flowGatewayDetail').textContent = '✅ Token valid';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 5: Token valid — Gateway proxying request to Backend API at localhost:3003</span>';
  await sleep(250);

  // Step 8: Proxy to backend
  logFlowStep('info', `🚪 Gateway: Proxying ${method} ${path} → Backend at localhost:3003`);
  $('#flowArrow3').classList.add('active');
  $('#flowArrow3Label').textContent = shortPath;
  await sleep(250);

  // Step 9: Backend processes
  logFlowStep('info', `⚙️ Backend: Processing ${method} ${path}`);
  $('#flowBackend').classList.add('active');
  $('#flowBackendDetail').textContent = 'Processing...';
  $('#flowStatus').innerHTML = '<span class="flow-status-text">🔄 Step 6: Backend API processing request and preparing response</span>';
  await sleep(350);

  // Step 10: Response flows back
  logFlowStep('pass', '⚙️ Backend: ✅ 200 OK — Response data ready');
  $('#flowBackend').classList.remove('active');
  $('#flowBackend').classList.add('success');
  $('#flowBackendDetail').textContent = '✅ 200 OK';
  $('#flowArrow3').classList.remove('active');
  $('#flowArrow3').classList.add('success');
  $('#flowArrow3Label').textContent = 'JSON data';
  $('#flowArrow2').classList.remove('active');
  $('#flowArrow2').classList.add('success');
  $('#flowArrow2Label').textContent = 'Response';
  await sleep(200);

  logFlowStep('pass', '🌐 Browser: ✅ Data received and displayed');
  $('#flowBrowser').classList.remove('active');
  $('#flowBrowser').classList.add('success');
  $('#flowBrowserDetail').textContent = '✅ Data received';
  $('#flowStatus').innerHTML = `<span class="flow-status-text">✅ Complete — ${method} ${path} → 200 OK — Full round trip through Gateway with token validation</span>`;
}

// ══════════════════════════════════════════════════════════════
// API CALLS
// ══════════════════════════════════════════════════════════════

async function apiCall(method, path) {
  const startTime = Date.now();
  const flowPromise = animateApiFlow(method, path);

  try {
    const res = await fetch(`${GATEWAY_URL}${path}`, {
      method,
      headers: { 'Authorization': `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
    });

    const data = await res.json();
    const elapsed = Date.now() - startTime;
    await flowPromise;

    $('#responseMeta').style.display = 'flex';
    $('#responseMethod').textContent = method;
    $('#responseUrl').textContent = path;
    $('#responseStatus').textContent = res.status;
    $('#responseStatus').className = `meta-status s${res.status}`;
    $('#responseTime').textContent = `${elapsed}ms`;

    // Show gateway headers
    const gwHeader = res.headers.get('x-gateway-validated');
    $('#responseGateway').textContent = gwHeader === 'true' ? '✅ Gateway Validated' : '';

    $('#responseBody').textContent = JSON.stringify(data, null, 2);

    if (!res.ok) {
      await animateApiFlow(method, path, false);
      throw new Error(data.message || `HTTP ${res.status}`);
    }
    return data;
  } catch (err) {
    if (!err.message.includes('HTTP')) await animateApiFlow(method, path, false);
    throw err;
  }
}

function switchTab(tab) {
  $$('.api-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  $$('.api-panel').forEach(p => p.classList.toggle('active', p.id === `panel-${tab}`));
}

// ── Fines ────────────────────────────────────────────────

async function fetchFines() {
  const content = $('#finesContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Loading fines via Gateway...</div>';
  try {
    const data = await apiCall('GET', '/api/fines');
    const fines = data.data;
    content.innerHTML = `
      <div style="overflow-x:auto">
      <table class="fines-table">
        <thead><tr><th>ID</th><th>Plate</th><th>Type</th><th>Description</th><th>Amount</th><th>Date</th><th>Location</th><th>Status</th></tr></thead>
        <tbody>${fines.map(f => `<tr>
          <td style="font-family:var(--mono);font-size:0.78rem;color:var(--text-muted)">${f.id}</td>
          <td style="font-weight:700">${f.plateNumber}</td>
          <td>${f.type}</td>
          <td style="color:var(--text-secondary);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${f.description}">${f.description}</td>
          <td class="fine-amount">${f.amount} ${f.currency}</td>
          <td style="color:var(--text-secondary)">${f.date}</td>
          <td style="color:var(--text-muted);font-size:0.78rem">${f.location}</td>
          <td><span class="status-badge status-${f.status.toLowerCase().replace(/\\s+/g, '-')}">${f.status}</span></td>
        </tr>`).join('')}</tbody>
      </table></div>
      <p style="margin-top:14px;font-size:0.75rem;color:var(--text-muted)">✅ ${fines.length} fines retrieved via API Gateway • Token validated at Gateway • Data from Backend API at localhost:3003</p>`;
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
    const g = data.data;
    content.innerHTML = renderGoldCard(g);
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
      apiCall('GET', '/api/gold/24k'),
      apiCall('GET', '/api/gold/22k'),
      apiCall('GET', '/api/gold/18k'),
    ]);
    content.innerHTML = `<div class="gold-grid">${[d24.data, d22.data, d18.data].map(renderGoldCard).join('')}</div>`;
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

function renderGoldCard(g) {
  return `<div class="gold-card">
    <div class="gold-karat"><span class="gold-karat-label">${g.karat}</span><span class="gold-purity">Purity: ${g.purity}</span></div>
    <div class="gold-price">${g.pricePerGram} ${g.currency}</div>
    <div class="gold-price-label">per gram</div>
    <div class="gold-details">
      <div class="gold-detail-item"><span class="gold-detail-label">Per Ounce</span><span class="gold-detail-value">${g.pricePerOunce} ${g.currency}</span></div>
      <div class="gold-detail-item"><span class="gold-detail-label">Per Tola</span><span class="gold-detail-value">${g.pricePerTola} ${g.currency}</span></div>
      <div class="gold-detail-item"><span class="gold-detail-label">24h Change</span><span class="gold-change ${g.trend}">${g.trend === 'up' ? '▲' : '▼'} ${Math.abs(g.change24h)} (${Math.abs(g.changePercent)}%)</span></div>
      <div class="gold-detail-item"><span class="gold-detail-label">Updated</span><span class="gold-detail-value">${new Date(g.lastUpdated).toLocaleTimeString()}</span></div>
    </div>
  </div>`;
}

// ── Weather ──────────────────────────────────────────────

async function fetchWeather(country) {
  $$('.btn-country').forEach(b => b.classList.toggle('active', b.dataset.country === country));
  const content = $('#weatherContent');
  content.innerHTML = '<div class="loading-center"><div class="spinner"></div> Fetching weather...</div>';
  try {
    const data = await apiCall('GET', `/api/weather/${country}`);
    const cities = data.data;
    content.innerHTML = `
      <p style="margin-bottom:14px;font-size:0.88rem;font-weight:700">${data.country} — ${cities.length} cities</p>
      <div class="weather-grid">${cities.map(c => `
        <div class="weather-card">
          <div class="weather-icon">${c.icon}</div>
          <div class="weather-city">${c.city}</div>
          <div class="weather-condition">${c.condition}</div>
          <div class="weather-temp">${c.temp}°C</div>
          <div class="weather-details">
            <div><span>Feels like</span><span class="weather-detail-value">${c.feelsLike}°C</span></div>
            <div><span>Humidity</span><span class="weather-detail-value">${c.humidity}%</span></div>
            <div><span>Wind</span><span class="weather-detail-value">${c.wind}</span></div>
            <div><span>UV Index</span><span class="weather-detail-value">${c.uvIndex}</span></div>
          </div>
        </div>`).join('')}</div>
      <p style="margin-top:14px;font-size:0.75rem;color:var(--text-muted)">✅ ${cities.length} cities • Retrieved via Gateway (token validated) • Backend at localhost:3003</p>`;
  } catch (err) {
    content.innerHTML = `<div class="panel-placeholder" style="color:var(--error)">❌ ${err.message}</div>`;
  }
}

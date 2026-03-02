const express = require('express');
const cors = require('cors');
const { createRemoteJWKSet, jwtVerify } = require('jose');
const http = require('http');

const app = express();
const PORT = 3002;
const IDP_URL = 'http://localhost:3001';
const BACKEND_URL = 'http://localhost:3003';

app.use(cors({ origin: '*' }));

// ── State ─────────────────────────────────────────────────
const requestLogs = [];
const sseClients = [];
let machineToken = null;
let machineTokenClaims = null;
let machineTokenExpiry = 0;
let machineTokenStatus = 'pending';

function addLog(entry) {
  const log = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), timestamp: new Date().toISOString(), ...entry };
  requestLogs.push(log);
  if (requestLogs.length > 200) requestLogs.shift();
  sseClients.forEach(res => {
    try { res.write('data: ' + JSON.stringify(log) + '\n\n'); } catch (e) { }
  });
  return log;
}

// ── JWKS setup ────────────────────────────────────────────
const JWKS = createRemoteJWKSet(new URL(IDP_URL + '/.well-known/jwks.json'));

// ══════════════════════════════════════════════════════════════
// CLIENT CREDENTIALS — Get machine token from IdP
// ══════════════════════════════════════════════════════════════
async function acquireMachineToken() {
  try {
    const resp = await fetch(IDP_URL + '/auth/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'client_credentials',
        client_id: 'gateway-service',
        client_secret: 'gw-secret-2026!',
        scope: 'api:read api:write',
      }),
    });

    if (!resp.ok) {
      console.error('❌ Failed to get machine token:', await resp.text());
      machineTokenStatus = 'error';
      return;
    }

    const data = await resp.json();
    machineToken = data.access_token;

    // Decode for display
    const parts = machineToken.split('.');
    machineTokenClaims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    machineTokenExpiry = machineTokenClaims.exp * 1000;
    machineTokenStatus = 'active';

    console.log('🤖 Machine token acquired (expires: ' + new Date(machineTokenExpiry).toLocaleTimeString() + ')');

    // Schedule refresh 2 minutes before expiry
    const refreshIn = (data.expires_in - 120) * 1000;
    if (refreshIn > 0) {
      setTimeout(acquireMachineToken, refreshIn);
      console.log('   ⏱️  Auto-refresh scheduled in ' + Math.floor(refreshIn / 1000) + 's');
    }
  } catch (e) {
    console.error('❌ Machine token error:', e.message);
    machineTokenStatus = 'error';
    setTimeout(acquireMachineToken, 5000);
  }
}

// ══════════════════════════════════════════════════════════════
// PROXY — Forward to Backend with machine token
// ══════════════════════════════════════════════════════════════
function proxyToBackend(req, res, backendPath, flowType = 'c2b') {
  const targetUrl = BACKEND_URL + backendPath;
  const parsedUrl = new URL(targetUrl);

  const options = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port,
    path: parsedUrl.pathname + parsedUrl.search,
    method: req.method,
    headers: {
      ...req.headers,
      host: parsedUrl.host,
      'x-gateway-validated': 'true',
      'x-forwarded-for': req.ip,
      'x-flow-type': flowType,
    },
  };

  // Attach machine token for backend service-to-service auth
  if (machineToken) {
    options.headers['x-machine-token'] = 'Bearer ' + machineToken;
  }

  // Remove browser's auth header from backend request
  delete options.headers['authorization'];

  const proxyReq = http.request(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode, {
      ...proxyRes.headers,
      'x-gateway-validated': 'true',
      'x-backend-channel': 'client-credentials',
      'x-flow-type': flowType,
    });
    proxyRes.pipe(res, { end: true });
  });

  proxyReq.on('error', (err) => {
    console.error('❌ Proxy error:', err.message);
    res.status(502).json({ error: 'Bad Gateway', message: 'Backend unreachable: ' + err.message });
  });

  req.pipe(proxyReq, { end: true });
}

// ── Token validation middleware (user tokens) ─────────────
async function validateToken(req, res, next) {
  const authHeader = req.headers.authorization;
  const startTime = Date.now();

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    addLog({
      method: req.method, path: req.originalUrl, status: 401,
      tokenStatus: 'MISSING', reason: 'No Bearer token in Authorization header',
      latency: Date.now() - startTime, ip: req.ip,
      validationSteps: ['❌ Check Authorization header → MISSING'],
    });
    return res.status(401).json({ error: 'Unauthorized', message: 'Missing Bearer token' });
  }

  const token = authHeader.slice(7);

  let decodedHeader = {}, decodedPayload = {};
  try {
    const parts = token.split('.');
    decodedHeader = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    decodedPayload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  } catch (e) { }

  try {
    const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
      issuer: IDP_URL,
      audience: 'api-gateway',
    });

    const validationSteps = [
      '✅ Extract Bearer token from Authorization header',
      '✅ Decode JWT header → alg: ' + protectedHeader.alg + ', kid: ' + protectedHeader.kid,
      '✅ Fetch JWKS from IdP at ' + IDP_URL + '/.well-known/jwks.json',
      '✅ Match kid "' + protectedHeader.kid + '" to public key in JWKS',
      '✅ Verify RS256 signature using RSA public key',
      '✅ Validate issuer claim → "' + payload.iss + '" matches expected "' + IDP_URL + '"',
      '✅ Validate audience claim → "' + payload.aud + '" matches expected "api-gateway"',
      '✅ Check expiry → expires at ' + new Date(payload.exp * 1000).toLocaleTimeString() + ' (valid)',
      '✅ Token is VALID — forwarding request to backend',
      machineToken ? '🤖 Attaching machine token (client_credentials) to backend request' : '⚠️ No machine token acquired',
    ];

    addLog({
      method: req.method, path: req.originalUrl, status: 200,
      tokenStatus: 'VALID', user: payload.username, roles: payload.roles,
      issuer: payload.iss, audience: payload.aud, algorithm: protectedHeader.alg,
      kid: protectedHeader.kid, subject: payload.sub, email: payload.email,
      issuedAt: new Date(payload.iat * 1000).toISOString(),
      expiresAt: new Date(payload.exp * 1000).toISOString(),
      jti: payload.jti,
      latency: Date.now() - startTime, ip: req.ip,
      validationSteps,
      machineTokenActive: !!machineToken,
    });

    req.user = payload;
    next();
  } catch (err) {
    const reason = err.code === 'ERR_JWT_EXPIRED' ? 'Token expired'
      : err.code === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED' ? 'Invalid signature'
        : err.code === 'ERR_JWT_CLAIM_VALIDATION_FAILED' ? 'Claim validation failed: ' + err.message
          : 'Verification error: ' + err.message;

    const validationSteps = [
      '✅ Extract Bearer token from Authorization header',
      '✅ Decode JWT header → alg: ' + (decodedHeader.alg || '?') + ', kid: ' + (decodedHeader.kid || '?'),
      '✅ Fetch JWKS from IdP',
      '❌ FAILED: ' + reason,
    ];

    addLog({
      method: req.method, path: req.originalUrl, status: 401,
      tokenStatus: 'INVALID', reason, errorCode: err.code,
      latency: Date.now() - startTime, ip: req.ip,
      validationSteps,
    });

    return res.status(401).json({ error: 'Unauthorized', message: reason });
  }
}

// ── API Discovery Endpoint (for MCP Server) ──────────────
app.get('/api/discovery', (req, res) => {
  res.json({
    name: 'API Gateway — Service Discovery',
    version: '1.0.0',
    gateway_url: `http://localhost:${PORT}`,
    idp_url: IDP_URL,
    backend_url: BACKEND_URL,
    endpoints: [
      {
        id: 'get_fines',
        method: 'GET',
        path: '/api/fines',
        description: 'Retrieve all traffic fines for the authenticated user',
        parameters: [],
        tags: ['fines', 'traffic'],
      },
      {
        id: 'get_gold_24k',
        method: 'GET',
        path: '/api/gold/24k',
        description: 'Get current 24-karat gold price (Dubai market)',
        parameters: [{ name: 'karat', in: 'path', values: ['24k', '22k', '18k'] }],
        tags: ['gold', 'prices', 'market'],
      },
      {
        id: 'get_gold_22k',
        method: 'GET',
        path: '/api/gold/22k',
        description: 'Get current 22-karat gold price (Dubai market)',
        parameters: [{ name: 'karat', in: 'path', values: ['24k', '22k', '18k'] }],
        tags: ['gold', 'prices', 'market'],
      },
      {
        id: 'get_gold_18k',
        method: 'GET',
        path: '/api/gold/18k',
        description: 'Get current 18-karat gold price (Dubai market)',
        parameters: [{ name: 'karat', in: 'path', values: ['24k', '22k', '18k'] }],
        tags: ['gold', 'prices', 'market'],
      },
      {
        id: 'get_weather_uae',
        method: 'GET',
        path: '/api/weather/uae',
        description: 'Get current weather for major UAE cities',
        parameters: [{ name: 'country', in: 'path', values: ['uae', 'india'] }],
        tags: ['weather', 'uae'],
      },
      {
        id: 'get_weather_india',
        method: 'GET',
        path: '/api/weather/india',
        description: 'Get current weather for major Indian cities',
        parameters: [{ name: 'country', in: 'path', values: ['uae', 'india'] }],
        tags: ['weather', 'india'],
      },
    ],
    authentication: {
      type: 'Bearer JWT',
      token_endpoint: IDP_URL + '/auth/token',
      token_exchange_endpoint: IDP_URL + '/auth/token-exchange',
      jwks_uri: IDP_URL + '/.well-known/jwks.json',
      supported_flows: ['c2b', 'b2b', 'ai-agent'],
    },
  });
});

// ── Proxy routes (C2B — user-initiated) ───────────────────
app.all('/api/*', validateToken, (req, res) => {
  proxyToBackend(req, res, req.originalUrl, 'c2b');
});

// ── Proxy routes (B2B — system-initiated, no user JWT) ────
app.all('/b2b/api/*', (req, res) => {
  const startTime = Date.now();

  if (!machineToken) {
    addLog({
      method: req.method, path: req.originalUrl, status: 503,
      tokenStatus: 'B2B_NO_TOKEN', reason: 'Machine token not yet acquired',
      latency: Date.now() - startTime, ip: req.ip,
      flowType: 'b2b',
      validationSteps: ['❌ B2B flow: No machine token available — IdP may be unreachable'],
    });
    return res.status(503).json({ error: 'Service Unavailable', message: 'Machine token not acquired yet' });
  }

  const validationSteps = [
    '🤖 B2B Flow: System-initiated request (no user JWT)',
    '✅ Machine token available (client_credentials grant)',
    '✅ Client: gateway-service | Scopes: api:read api:write',
    '✅ Token expires: ' + new Date(machineTokenExpiry).toLocaleTimeString(),
    '🤖 Attaching machine token as x-machine-token header',
    '→ Proxying to backend at ' + BACKEND_URL,
  ];

  addLog({
    method: req.method, path: req.originalUrl, status: 200,
    tokenStatus: 'B2B_MACHINE', reason: 'System-to-system call using client_credentials',
    latency: Date.now() - startTime, ip: req.ip,
    flowType: 'b2b',
    validationSteps,
    machineTokenActive: true,
    user: 'gateway-service (system)',
    roles: ['service'],
  });

  // Strip /b2b prefix and forward to backend
  const backendPath = req.originalUrl.replace(/^\/b2b/, '');
  proxyToBackend(req, res, backendPath, 'b2b');
});

// ── Admin API ───────────────────────────────────────────
app.use('/admin', express.json());

app.get('/admin/api/logs', (req, res) => {
  res.json({ logs: requestLogs.slice(-50), stats: getStats() });
});

app.get('/admin/api/events', (req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  sseClients.push(res);
  req.on('close', () => { const i = sseClients.indexOf(res); if (i >= 0) sseClients.splice(i, 1); });
});

app.get('/admin/api/security-status', (req, res) => {
  res.json({
    machineToken: machineToken ? {
      status: machineTokenStatus,
      claims: machineTokenClaims,
      expiresAt: new Date(machineTokenExpiry).toISOString(),
      timeRemaining: Math.max(0, machineTokenExpiry - Date.now()),
    } : { status: machineTokenStatus },
    backendUrl: BACKEND_URL,
    clientId: 'gateway-service',
    grantType: 'client_credentials',
    scopes: 'api:read api:write',
  });
});

function getStats() {
  const total = requestLogs.length;
  const valid = requestLogs.filter(l => l.tokenStatus === 'VALID').length;
  const invalid = requestLogs.filter(l => l.tokenStatus === 'INVALID').length;
  const missing = requestLogs.filter(l => l.tokenStatus === 'MISSING').length;
  const avgLatency = total ? Math.round(requestLogs.reduce((s, l) => s + (l.latency || 0), 0) / total) : 0;
  return { total, valid, invalid, missing, avgLatency };
}

// ── Admin Dashboard ─────────────────────────────────────
app.get('/admin', (req, res) => {
  res.send(getGatewayAdminHTML());
});

function getGatewayAdminHTML() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>API Gateway — Admin Console</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#0a0a1a;color:#e0e0e0;min-height:100vh}
.header{padding:28px 32px;border-bottom:1px solid rgba(255,255,255,0.06);background:rgba(255,255,255,0.015)}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#10b981,#34d399,#6ee7b7);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.subtitle{color:#888;font-size:0.88rem}
.container{max-width:1400px;margin:0 auto;padding:24px 32px}
.info-banner{background:linear-gradient(135deg,rgba(16,185,129,0.08),rgba(52,211,153,0.05));border:1px solid rgba(16,185,129,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#6ee7b7;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(16,185,129,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#6ee7b7}
.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#10b981,#34d399);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.75rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}
.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(400px,1fr));gap:20px;margin-bottom:20px}
table{width:100%;border-collapse:collapse;font-size:0.82rem}
th{text-align:left;padding:10px 12px;color:#666;border-bottom:1px solid rgba(255,255,255,0.08);font-weight:600;font-size:0.72rem;text-transform:uppercase;letter-spacing:0.5px}
td{padding:10px 12px;border-bottom:1px solid rgba(255,255,255,0.04)}
pre{background:rgba(0,0,0,0.3);padding:16px;border-radius:12px;font-size:0.78rem;overflow-x:auto;font-family:'JetBrains Mono',monospace;line-height:1.7;border:1px solid rgba(255,255,255,0.04)}
.badge{display:inline-block;padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:700}
.badge-valid{background:rgba(16,185,129,0.15);color:#34d399}
.badge-invalid{background:rgba(239,68,68,0.15);color:#f87171}
.badge-missing{background:rgba(251,191,36,0.15);color:#fbbf24}
.badge-machine{background:rgba(99,102,241,0.15);color:#a5b4fc}
.tabs{display:flex;gap:6px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06);padding-bottom:12px;flex-wrap:wrap}
.tab{padding:6px 16px;background:none;border:1px solid rgba(255,255,255,0.06);border-radius:8px;color:#888;font-family:'Inter',sans-serif;font-size:0.78rem;cursor:pointer;transition:0.2s}
.tab:hover{color:#e0e0e0;border-color:rgba(255,255,255,0.15)}
.tab.active{background:rgba(16,185,129,0.12);border-color:rgba(16,185,129,0.3);color:#6ee7b7}
.tab-content{display:none}.tab-content.active{display:block}
.flow{display:flex;align-items:center;justify-content:center;gap:10px;padding:20px;flex-wrap:wrap}
.flow-step{background:rgba(16,185,129,0.06);border:1px solid rgba(16,185,129,0.15);border-radius:12px;padding:12px 16px;text-align:center;min-width:110px}
.flow-step .num{font-size:0.65rem;color:#10b981;font-weight:700;margin-bottom:3px}
.flow-step .label{font-size:0.72rem;font-weight:600}
.flow-step .detail{font-size:0.65rem;color:#666;margin-top:3px}
.flow-arr{color:#444;font-size:1rem}
.req-card{background:rgba(0,0,0,0.15);border:1px solid rgba(255,255,255,0.04);border-radius:12px;padding:16px;margin-bottom:12px}
.req-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.req-method{font-family:'JetBrains Mono',monospace;font-weight:700;font-size:0.88rem}
.req-steps{font-size:0.78rem;line-height:1.9}
.req-steps div{padding:2px 0}
.claims-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-top:10px}
.claim-item{background:rgba(0,0,0,0.2);border-radius:8px;padding:8px 12px}
.claim-label{font-size:0.65rem;color:#666;text-transform:uppercase;letter-spacing:0.5px}
.claim-value{font-size:0.78rem;font-weight:600;font-family:'JetBrains Mono',monospace;margin-top:2px;word-break:break-all}
.status-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.status-dot.green{background:#10b981;box-shadow:0 0 6px rgba(16,185,129,0.5)}
.status-dot.red{background:#ef4444;box-shadow:0 0 6px rgba(239,68,68,0.5)}
.status-dot.yellow{background:#f59e0b;box-shadow:0 0 6px rgba(245,158,11,0.5)}
.refresh{background:linear-gradient(135deg,#10b981,#059669);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
@media(max-width:900px){.grid{grid-template-columns:1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}.claims-grid{grid-template-columns:1fr 1fr}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>🚪 API Gateway Console</h1>
      <p class="subtitle">Token Validation, Client Credentials & Request Routing</p>
    </div>
    <button class="refresh" onclick="loadData()">↻ Refresh</button>
  </div>
</div>
<div class="container">

<div class="info-banner">
  <h3>🔒 What does the API Gateway do?</h3>
  <p>The Gateway validates <strong>user tokens</strong> (JWT from the browser), and then forwards requests to backend APIs using its own <strong>machine token</strong> obtained via the <strong>OAuth2 Client Credentials</strong> grant. This means the backend verifies <strong>two layers of auth</strong>: the Gateway first validated the user's JWT, and then the Gateway authenticates <em>itself</em> to the backend with a separate machine token — proving the request came from a trusted service.</p>
</div>

<!-- Validation Pipeline -->
<div class="section">
  <h2>🔄 Gateway Security Pipeline</h2>
  <p class="desc">Every request passes through these security checks. The Gateway validates the user's JWT, then forwards using its own machine token.</p>
  <div class="flow">
    <div class="flow-step"><div class="num">1</div><div class="label">Extract Token</div><div class="detail">Authorization: Bearer</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">2</div><div class="label">Decode JWT</div><div class="detail">Header + Payload</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">3</div><div class="label">Fetch JWKS</div><div class="detail">Public key from IdP</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">4</div><div class="label">Verify Signature</div><div class="detail">RS256 + kid match</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">5</div><div class="label">Check Claims</div><div class="detail">iss, aud, exp</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(99,102,241,0.3);background:rgba(99,102,241,0.06)"><div class="num" style="color:#6366f1">6</div><div class="label">Attach Machine Token</div><div class="detail">client_credentials JWT</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">7</div><div class="label">Proxy to Backend</div><div class="detail">localhost:3003</div></div>
  </div>
</div>

<!-- Stats -->
<div class="stats" id="stats"></div>

<!-- Tabs -->
<div class="tabs">
  <button class="tab active" onclick="switchTab('requests')">📋 Live Request Log</button>
  <button class="tab" onclick="switchTab('machine')">🤖 Machine Token</button>
</div>

<!-- Requests Tab -->
<div class="tab-content active" id="tab-requests">
  <div class="section">
    <h2>● Live Request Log</h2>
    <p class="desc">Each card shows the full token validation pipeline and the decoded JWT claims.</p>
    <div id="requestLog"></div>
  </div>
</div>

<!-- Machine Token Tab -->
<div class="tab-content" id="tab-machine">
  <div class="grid">
    <div class="section">
      <h2>🤖 Machine Token (Client Credentials)</h2>
      <p class="desc">This token was acquired by the Gateway from the IdP using the <code>client_credentials</code> grant. It represents the <strong>Gateway service itself</strong> (not any user). It's attached to every backend request as <code>x-machine-token</code> header.</p>
      <div id="machineTokenInfo">Loading...</div>
    </div>
    <div class="section">
      <h2>📘 How Client Credentials Works</h2>
      <p class="desc">The Client Credentials grant (RFC 6749 §4.4) is a machine-to-machine OAuth2 flow.</p>
      <div style="font-size:0.78rem;color:#888;line-height:2">
        <div>1️⃣ Gateway sends <code style="color:#6ee7b7">client_id</code> + <code style="color:#6ee7b7">client_secret</code> to IdP's <code style="color:#6ee7b7">/auth/token</code></div>
        <div>2️⃣ IdP validates the client credentials against its registered clients table</div>
        <div>3️⃣ IdP issues a JWT with <code style="color:#6ee7b7">sub=client_id</code>, <code style="color:#6ee7b7">grant_type=client_credentials</code>, scopes</div>
        <div>4️⃣ Gateway stores the token and auto-refreshes before expiry</div>
        <div>5️⃣ On every backend request, Gateway sends the machine token as <code style="color:#6ee7b7">x-machine-token: Bearer &lt;jwt&gt;</code></div>
        <div>6️⃣ Backend verifies the machine token's signature via JWKS, confirming the request is from a trusted service</div>
        <div style="margin-top:8px;color:#a5b4fc">🔑 <strong>Key point:</strong> No user is involved — this token represents the <em>service</em>, not a person</div>
      </div>
    </div>
  </div>
</div>

</div>

<script>
const TAB_NAMES = ['requests','machine'];
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => t.classList.toggle('active', TAB_NAMES[i] === name));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
}

async function loadData() {
  try {
    const [logsResp, secResp] = await Promise.all([
      fetch('/admin/api/logs'),
      fetch('/admin/api/security-status'),
    ]);
    const logsData = await logsResp.json();
    const sec = await secResp.json();

    // Stats
    const s = logsData.stats;
    document.getElementById('stats').innerHTML = [
      s.total+':TOTAL REQUESTS', s.valid+' ✅:TOKEN VALID', s.invalid+' ❌:TOKEN INVALID',
      s.missing+' ⚠️:TOKEN MISSING', s.avgLatency+'ms:AVG LATENCY',
      (sec.machineToken.status==='active'?'🟢':'🔴')+':MACHINE TOKEN'
    ].map(s => {
      const [v,l] = s.split(':');
      return '<div class="stat"><div class="stat-num">'+v+'</div><div class="stat-label">'+l+'</div></div>';
    }).join('');

    // Request log
    const logs = logsData.logs.slice().reverse();
    if (!logs.length) {
      document.getElementById('requestLog').innerHTML = '<p style="color:#555;text-align:center;padding:20px">No requests yet. Use the frontend to make API calls.</p>';
    } else {
      document.getElementById('requestLog').innerHTML = logs.map(l => {
        const badge = l.tokenStatus === 'VALID' ? '<span class="badge badge-valid">VALID</span>'
          : l.tokenStatus === 'INVALID' ? '<span class="badge badge-invalid">INVALID</span>'
          : '<span class="badge badge-missing">MISSING</span>';
        const machineBadge = l.machineTokenActive ? ' <span class="badge badge-machine">🤖 Machine Token</span>' : '';

        let claimsHTML = '';
        if (l.tokenStatus === 'VALID') {
          claimsHTML = '<div class="claims-grid">' +
            [['USER', l.user], ['EMAIL', l.email], ['SUBJECT', l.subject], ['ROLES', (l.roles||[]).join(', ')],
             ['ALGORITHM', l.algorithm], ['KEY ID', l.kid], ['ISSUER', l.issuer], ['AUDIENCE', l.audience],
             ['ISSUED AT', l.issuedAt ? new Date(l.issuedAt).toLocaleString() : '-'],
             ['EXPIRES AT', l.expiresAt ? new Date(l.expiresAt).toLocaleString() : '-'],
             ['JWT ID', l.jti || '-'], ['LATENCY', (l.latency||0) + 'ms']]
            .map(([k,v]) => '<div class="claim-item"><div class="claim-label">'+k+'</div><div class="claim-value">'+v+'</div></div>')
            .join('') + '</div>';
        }

        return '<div class="req-card">' +
          '<div class="req-header"><div><span class="req-method">' + l.method + '</span> <span style="color:#888">' + l.path + '</span></div><div>'+badge+machineBadge+' <span style="color:#555;font-size:0.72rem">' + new Date(l.timestamp).toLocaleTimeString() + '</span></div></div>' +
          '<div class="req-steps">' + (l.validationSteps||[]).map(s => '<div>'+s+'</div>').join('') + '</div>' +
          claimsHTML +
        '</div>';
      }).join('');
    }

    // Machine token tab
    if (sec.machineToken.status === 'active' && sec.machineToken.claims) {
      const mc = sec.machineToken.claims;
      const timeLeft = sec.machineToken.timeRemaining;
      const mins = Math.floor(timeLeft / 60000);
      const secs = Math.floor((timeLeft % 60000) / 1000);
      document.getElementById('machineTokenInfo').innerHTML =
        '<div class="claims-grid" style="margin-top:0">' +
          '<div class="claim-item"><div class="claim-label">STATUS</div><div class="claim-value" style="color:#34d399"><span class="status-dot green"></span>ACTIVE</div></div>' +
          '<div class="claim-item"><div class="claim-label">SUBJECT (sub)</div><div class="claim-value">' + mc.sub + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">CLIENT NAME</div><div class="claim-value">' + mc.client_name + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">GRANT TYPE</div><div class="claim-value" style="color:#a5b4fc">' + mc.grant_type + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">SCOPE</div><div class="claim-value">' + mc.scope + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">ISSUER</div><div class="claim-value">' + mc.iss + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">AUDIENCE</div><div class="claim-value">' + mc.aud + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">ISSUED AT</div><div class="claim-value">' + new Date(mc.iat * 1000).toLocaleString() + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">EXPIRES AT</div><div class="claim-value">' + new Date(mc.exp * 1000).toLocaleString() + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">TIME REMAINING</div><div class="claim-value" style="color:#fbbf24">' + mins + 'm ' + secs + 's</div></div>' +
          '<div class="claim-item"><div class="claim-label">JWT ID</div><div class="claim-value" style="font-size:0.68rem">' + mc.jti + '</div></div>' +
          '<div class="claim-item"><div class="claim-label">ALGORITHM</div><div class="claim-value">RS256</div></div>' +
        '</div>';
    } else {
      document.getElementById('machineTokenInfo').innerHTML = '<p style="color:#f87171;padding:20px;text-align:center">❌ Machine token not acquired. Status: ' + sec.machineToken.status + '</p>';
    }

  } catch(e) { console.error(e); }
}
loadData(); setInterval(loadData, 3000);

// SSE for live updates
const es = new EventSource('/admin/api/events');
es.onmessage = () => loadData();
</script>
</body></html>`;
}

// ── Start ───────────────────────────────────────────────
app.listen(PORT, () => {
  console.log('🚪 API Gateway running at http://localhost:' + PORT);
  console.log('   Admin dashboard: http://localhost:' + PORT + '/admin');
  console.log('   Backend proxy → ' + BACKEND_URL);
  // Acquire machine token after startup
  setTimeout(acquireMachineToken, 1000);
});

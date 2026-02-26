const express = require('express');
const cors = require('cors');
const { createRemoteJWKSet, jwtVerify } = require('jose');
const http = require('http');

const app = express();
const PORT = 3002;
const IDP_URL = 'http://localhost:3001';
const BACKEND_URL = 'http://localhost:3003';

app.use(cors({ origin: '*' }));

// ── State: request logs ───────────────────────────────────
const requestLogs = [];
const sseClients = [];

function addLog(entry) {
    const log = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), timestamp: new Date().toISOString(), ...entry };
    requestLogs.push(log);
    if (requestLogs.length > 200) requestLogs.shift();
    sseClients.forEach(res => {
        try { res.write(`data: ${JSON.stringify(log)}\n\n`); } catch (e) { }
    });
    return log;
}

// ── JWKS setup ────────────────────────────────────────────
const JWKS = createRemoteJWKSet(new URL(`${IDP_URL}/.well-known/jwks.json`));

// ── Token validation middleware ───────────────────────────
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

    // Decode token parts for logging (without verification)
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
            decodedHeader: JSON.stringify(decodedHeader),
            decodedPayload: JSON.stringify(decodedPayload),
        });

        req.user = payload;
        next();
    } catch (err) {
        const reason = err.code === 'ERR_JWT_EXPIRED' ? 'Token expired'
            : err.code === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED' ? 'Invalid signature'
                : err.code === 'ERR_JWT_CLAIM_VALIDATION_FAILED' ? `Claim validation failed: ${err.message}`
                    : `Verification error: ${err.message}`;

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
            decodedHeader: JSON.stringify(decodedHeader),
            decodedPayload: JSON.stringify(decodedPayload),
        });

        return res.status(401).json({ error: 'Unauthorized', message: reason });
    }
}

// ── Manual proxy for /api/* routes ────────────────────────
app.all('/api/*', validateToken, (req, res) => {
    const targetUrl = `${BACKEND_URL}${req.originalUrl}`;
    const parsedUrl = new URL(targetUrl);

    const options = {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port,
        path: parsedUrl.pathname + parsedUrl.search,
        method: req.method,
        headers: {
            ...req.headers,
            host: `${parsedUrl.hostname}:${parsedUrl.port}`,
            'x-gateway-user': req.user?.username || 'unknown',
            'x-gateway-roles': (req.user?.roles || []).join(','),
        },
    };

    delete options.headers['connection'];
    delete options.headers['transfer-encoding'];

    const proxyReq = http.request(options, (proxyRes) => {
        res.writeHead(proxyRes.statusCode, {
            ...proxyRes.headers,
            'x-gateway': 'api-gateway',
            'x-gateway-validated': 'true',
        });
        proxyRes.pipe(res, { end: true });
    });

    proxyReq.on('error', (err) => {
        addLog({
            method: req.method, path: req.originalUrl, status: 502,
            tokenStatus: 'N/A', reason: 'Backend unreachable: ' + err.message,
            latency: 0, ip: req.ip, validationSteps: ['❌ Backend connection failed'],
        });
        res.status(502).json({ error: 'Bad Gateway', message: 'Backend service is unreachable' });
    });

    req.pipe(proxyReq, { end: true });
});

// ── Admin API ───────────────────────────────────────────
app.use('/admin', express.json());

app.get('/admin/api/logs', (req, res) => {
    res.json({ logs: requestLogs.slice(-100).reverse(), total: requestLogs.length });
});

// ── SSE for live logs ───────────────────────────────────
app.get('/admin/events', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(`data: ${JSON.stringify({ type: 'connected', message: 'Gateway SSE connected' })}\n\n`);
    sseClients.push(res);
    req.on('close', () => { const i = sseClients.indexOf(res); if (i > -1) sseClients.splice(i, 1); });
});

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
body{font-family:'Inter',sans-serif;background:#06061a;color:#e0e0e0;min-height:100vh}
.header{padding:28px 32px;border-bottom:1px solid rgba(255,255,255,0.06);background:rgba(255,255,255,0.015)}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#10b981,#34d399,#6ee7b7);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.subtitle{color:#888;font-size:0.88rem;display:flex;align-items:center;gap:8px}
.container{max-width:1400px;margin:0 auto;padding:24px 32px}
.live-dot{width:8px;height:8px;border-radius:50%;background:#10b981;display:inline-block;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.3}}

.info-banner{background:linear-gradient(135deg,rgba(16,185,129,0.08),rgba(52,211,153,0.04));border:1px solid rgba(16,185,129,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#6ee7b7;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(16,185,129,0.12);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#6ee7b7}

.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800}
.stat-num.green{background:linear-gradient(135deg,#10b981,#6ee7b7);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-num.red{background:linear-gradient(135deg,#ef4444,#f87171);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-num.blue{background:linear-gradient(135deg,#6366f1,#818cf8);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.72rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}

.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}

/* Flow */
.flow{display:flex;align-items:center;justify-content:center;gap:8px;padding:16px;flex-wrap:wrap}
.flow-step{background:rgba(16,185,129,0.05);border:1px solid rgba(16,185,129,0.12);border-radius:10px;padding:12px 16px;text-align:center;min-width:120px;font-size:0.78rem}
.flow-step .num{font-size:0.65rem;color:#10b981;font-weight:700;margin-bottom:2px}
.flow-step .label{font-weight:600;font-size:0.75rem}
.flow-arr{color:#444;font-size:1rem}

/* Log entries */
.log-card{background:rgba(0,0,0,0.15);border:1px solid rgba(255,255,255,0.04);border-radius:12px;padding:16px 20px;margin-bottom:12px;transition:0.2s}
.log-card:hover{border-color:rgba(255,255,255,0.1)}
.log-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:8px}
.log-method{font-weight:800;font-size:0.85rem;color:#e0e0e0}
.log-path{font-family:'JetBrains Mono',monospace;font-size:0.82rem;color:#888}
.log-time{font-size:0.72rem;color:#555;font-family:'JetBrains Mono',monospace}
.badge{padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:700;display:inline-block}
.badge-valid{background:rgba(16,185,129,0.12);color:#34d399}
.badge-invalid{background:rgba(239,68,68,0.12);color:#f87171}
.badge-missing{background:rgba(245,158,11,0.12);color:#fbbf24}

/* Validation steps */
.val-steps{margin-top:10px;padding:12px 16px;background:rgba(0,0,0,0.2);border-radius:10px}
.val-step{font-size:0.75rem;padding:3px 0;font-family:'JetBrains Mono',monospace;line-height:1.6}
.val-step.pass{color:#6ee7b7}
.val-step.fail{color:#f87171}

/* Token details in log */
.log-details{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px;margin-top:10px}
.log-detail{background:rgba(0,0,0,0.15);border-radius:8px;padding:8px 12px}
.log-detail-label{font-size:0.65rem;color:#555;text-transform:uppercase;letter-spacing:0.3px}
.log-detail-value{font-size:0.78rem;font-weight:600;font-family:'JetBrains Mono',monospace;margin-top:2px;word-break:break-all;color:#a5b4fc}

.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.refresh{background:linear-gradient(135deg,#10b981,#34d399);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.clear{background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.2);color:#f87171;padding:6px 14px;border-radius:8px;cursor:pointer;font-size:0.78rem;font-family:'Inter',sans-serif;margin-left:8px}
.empty{color:#555;padding:30px;text-align:center;font-size:0.85rem}

@media(max-width:900px){.log-details{grid-template-columns:1fr 1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>🚪 API Gateway Console</h1>
      <p class="subtitle"><span class="live-dot"></span> Live Request Monitor & Token Validator</p>
    </div>
    <div>
      <button class="refresh" onclick="loadData()">↻ Refresh</button>
      <button class="clear" onclick="document.getElementById('logs').innerHTML=''">Clear</button>
    </div>
  </div>
</div>
<div class="container">

<div class="info-banner">
  <h3>📘 What does the API Gateway do?</h3>
  <p>The API Gateway sits between the browser and the backend APIs. For every request, it: <strong>1)</strong> Extracts the <code>Bearer</code> token from the <code>Authorization</code> header, <strong>2)</strong> Fetches the IdP's public key from <code>/.well-known/jwks.json</code>, <strong>3)</strong> Verifies the JWT's RS256 signature, issuer, audience, and expiry, <strong>4)</strong> Only if valid, proxies the request to the backend API. If any check fails, it returns <code>401 Unauthorized</code> immediately.</p>
</div>

<div class="section">
  <h2>🔄 Gateway Validation Pipeline</h2>
  <p class="desc">Every API request goes through these validation steps before reaching the backend:</p>
  <div class="flow">
    <div class="flow-step"><div class="num">1</div><div class="label">Extract Bearer Token</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">2</div><div class="label">Decode JWT Header</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">3</div><div class="label">Fetch JWKS from IdP</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">4</div><div class="label">Match Key ID (kid)</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">5</div><div class="label">Verify RS256 Signature</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">6</div><div class="label">Check iss / aud / exp</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">7</div><div class="label">Proxy to Backend</div></div>
  </div>
</div>

<div class="stats" id="stats"></div>

<div class="section">
  <h2><span class="live-dot"></span> Live Request Log</h2>
  <p class="desc">Each card below shows a real request, including the full token validation pipeline (every check performed), the decoded JWT claims, and the routing decision. Click to expand details.</p>
  <div id="logs"><p class="empty">No requests yet. Make API calls from the frontend to see them appear here in real-time.</p></div>
</div>

</div>

<script>
let logs = [];

function badgeClass(s) { return s==='VALID'?'badge-valid':s==='INVALID'?'badge-invalid':'badge-missing'; }

function renderLogs() {
  const el = document.getElementById('logs');
  if (!logs.length) { el.innerHTML = '<p class="empty">No requests yet.</p>'; return; }

  el.innerHTML = logs.slice(0, 30).map((l, i) => {
    const steps = (l.validationSteps || []).map(s =>
      '<div class="val-step '+(s.startsWith('✅')?'pass':'fail')+'">'+s+'</div>'
    ).join('');

    let detailsHTML = '';
    if (l.tokenStatus === 'VALID') {
      detailsHTML = '<div class="log-details">' +
        '<div class="log-detail"><div class="log-detail-label">User</div><div class="log-detail-value">'+(l.user||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Email</div><div class="log-detail-value">'+(l.email||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Subject (sub)</div><div class="log-detail-value">'+(l.subject||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Roles</div><div class="log-detail-value">'+((l.roles||[]).join(', ')||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Algorithm</div><div class="log-detail-value">'+(l.algorithm||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Key ID (kid)</div><div class="log-detail-value">'+(l.kid||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Issuer (iss)</div><div class="log-detail-value">'+(l.issuer||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Audience (aud)</div><div class="log-detail-value">'+(l.audience||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Issued At</div><div class="log-detail-value">'+(l.issuedAt ? new Date(l.issuedAt).toLocaleString() : '—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Expires At</div><div class="log-detail-value">'+(l.expiresAt ? new Date(l.expiresAt).toLocaleString() : '—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">JWT ID (jti)</div><div class="log-detail-value" style="font-size:0.68rem">'+(l.jti||'—')+'</div></div>' +
        '<div class="log-detail"><div class="log-detail-label">Latency</div><div class="log-detail-value">'+l.latency+'ms</div></div>' +
      '</div>';
    } else if (l.tokenStatus === 'INVALID') {
      detailsHTML = '<div style="margin-top:8px;padding:10px 14px;background:rgba(239,68,68,0.06);border:1px solid rgba(239,68,68,0.12);border-radius:8px;font-size:0.78rem;color:#f87171"><strong>Failure reason:</strong> '+l.reason+'</div>';
    }

    return '<div class="log-card">' +
      '<div class="log-header">' +
        '<div><span class="log-method">'+l.method+'</span> <span class="log-path">'+l.path+'</span></div>' +
        '<div style="display:flex;align-items:center;gap:8px">' +
          '<span class="badge '+badgeClass(l.tokenStatus)+'">'+l.tokenStatus+'</span>' +
          '<span class="log-time">'+new Date(l.timestamp).toLocaleTimeString()+'</span>' +
        '</div>' +
      '</div>' +
      (steps ? '<div class="val-steps">'+steps+'</div>' : '') +
      detailsHTML +
    '</div>';
  }).join('');
}

function updateStats() {
  const total = logs.length;
  const valid = logs.filter(l => l.tokenStatus === 'VALID').length;
  const invalid = logs.filter(l => l.tokenStatus === 'INVALID').length;
  const missing = logs.filter(l => l.tokenStatus === 'MISSING').length;
  const avgLatency = total ? Math.round(logs.reduce((a,l)=>a+(l.latency||0),0)/total) : 0;

  document.getElementById('stats').innerHTML =
    '<div class="stat"><div class="stat-num blue">'+total+'</div><div class="stat-label">Total Requests</div></div>' +
    '<div class="stat"><div class="stat-num green">'+valid+'</div><div class="stat-label">Token Valid ✅</div></div>' +
    '<div class="stat"><div class="stat-num red">'+invalid+'</div><div class="stat-label">Token Invalid ❌</div></div>' +
    '<div class="stat"><div class="stat-num red">'+(missing)+'</div><div class="stat-label">Token Missing ⚠️</div></div>' +
    '<div class="stat"><div class="stat-num blue">'+avgLatency+'ms</div><div class="stat-label">Avg Latency</div></div>';
}

async function loadData() {
  try {
    const r = await fetch('/admin/api/logs');
    const d = await r.json();
    logs = d.logs;
    updateStats();
    renderLogs();
  } catch(e) { console.error(e); }
}

// SSE for real-time updates
const es = new EventSource('/admin/events');
es.onmessage = function(e) {
  const d = JSON.parse(e.data);
  if (d.method) {
    logs.unshift(d);
    updateStats();
    renderLogs();
  }
};

loadData();
</script>
</body></html>`;
}

// ── Start ───────────────────────────────────────────────
app.listen(PORT, () => {
    console.log('🚪 API Gateway running at http://localhost:' + PORT);
    console.log('   Admin dashboard: http://localhost:' + PORT + '/admin');
    console.log('   Proxying /api/* → ' + BACKEND_URL);
});

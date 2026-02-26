const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { exportJWK, SignJWT, generateKeyPair } = require('jose');

const app = express();
const PORT = 3001;

app.use(cors({ origin: '*', credentials: true }));
app.use(express.json());

// ── State ──────────────────────────────────────────────────
let rsaPublicKey, rsaPrivateKey, jwk, rsaPublicKeyPem;
const issuedTokens = [];
const activeSessions = new Map();
const tokenValidationLog = []; // tracks who validated tokens

const USERS = [
  { id: '1', username: 'admin', password: 'admin123', email: 'admin@gateway.io', roles: ['admin', 'user'] },
  { id: '2', username: 'user', password: 'user123', email: 'user@gateway.io', roles: ['user'] },
];

// ── Key Generation ─────────────────────────────────────────
async function initKeys() {
  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true });
  rsaPublicKey = publicKey;
  rsaPrivateKey = privateKey;
  const pubJwk = await exportJWK(publicKey);
  jwk = { ...pubJwk, kid: 'idp-key-1', alg: 'RS256', use: 'sig' };
  console.log('🔐 RSA key pair generated');
}

// ── OIDC Discovery ─────────────────────────────────────────
app.get('/.well-known/openid-configuration', (req, res) => {
  res.json({
    issuer: `http://localhost:${PORT}`,
    authorization_endpoint: `http://localhost:${PORT}/auth/login`,
    token_endpoint: `http://localhost:${PORT}/auth/login`,
    jwks_uri: `http://localhost:${PORT}/.well-known/jwks.json`,
    response_types_supported: ['token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
  });
});

// ── JWKS Endpoint ──────────────────────────────────────────
app.get('/.well-known/jwks.json', (req, res) => {
  // Log JWKS fetch for the admin dashboard
  tokenValidationLog.push({
    time: new Date().toISOString(),
    action: 'JWKS_FETCH',
    source: req.headers['user-agent']?.includes('node') ? 'API Gateway' : 'Browser',
    ip: req.ip,
  });
  res.json({ keys: [jwk] });
});

// ── Login / Token Issuance ─────────────────────────────────
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = USERS.find(u => u.username === username && u.password === password);

  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials', message: 'Username or password is incorrect' });
  }

  const now = Math.floor(Date.now() / 1000);
  const exp = now + 3600; // 1 hour
  const jti = crypto.randomUUID();

  const token = await new SignJWT({
    sub: user.id,
    username: user.username,
    email: user.email,
    roles: user.roles,
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'idp-key-1', typ: 'JWT' })
    .setIssuer(`http://localhost:${PORT}`)
    .setAudience('api-gateway')
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(rsaPrivateKey);

  const tokenRecord = {
    id: crypto.randomUUID(),
    jti,
    username: user.username,
    email: user.email,
    roles: user.roles,
    issuedAt: new Date(now * 1000).toISOString(),
    expiresAt: new Date(exp * 1000).toISOString(),
    algorithm: 'RS256',
    keyId: 'idp-key-1',
    claims: { sub: user.id, username: user.username, email: user.email, roles: user.roles, iss: `http://localhost:${PORT}`, aud: 'api-gateway', iat: now, exp, jti },
    rawToken: token,
  };
  issuedTokens.push(tokenRecord);
  activeSessions.set(user.username, { ...tokenRecord, lastActivity: new Date().toISOString() });

  res.json({
    access_token: token,
    token_type: 'Bearer',
    expires_in: 3600,
    user: { id: user.id, username: user.username, email: user.email, roles: user.roles },
  });
});

// ── Admin API ──────────────────────────────────────────────
app.get('/admin/api/sessions', (req, res) => {
  res.json({
    issuedTokens: issuedTokens.slice(-50),
    activeSessions: Array.from(activeSessions.values()),
    users: USERS.map(u => ({ id: u.id, username: u.username, email: u.email, roles: u.roles })),
    jwks: { keys: [jwk] },
    jwksLog: tokenValidationLog.slice(-20),
    oidcConfig: {
      issuer: `http://localhost:${PORT}`,
      authorization_endpoint: `http://localhost:${PORT}/auth/login`,
      token_endpoint: `http://localhost:${PORT}/auth/login`,
      jwks_uri: `http://localhost:${PORT}/.well-known/jwks.json`,
      response_types_supported: ['token'],
      id_token_signing_alg_values_supported: ['RS256'],
    },
    serverInfo: { port: PORT, uptime: process.uptime(), startedAt: new Date(Date.now() - process.uptime() * 1000).toISOString() },
  });
});

// ── Admin Dashboard ────────────────────────────────────────
app.get('/admin', (req, res) => {
  res.send(getAdminHTML());
});

function getAdminHTML() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Identity Provider — Admin Console</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#06061a;color:#e0e0e0;min-height:100vh}
.header{padding:28px 32px;border-bottom:1px solid rgba(255,255,255,0.06);background:rgba(255,255,255,0.015)}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#6366f1,#a78bfa,#c084fc);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.subtitle{color:#888;font-size:0.88rem}
.container{max-width:1400px;margin:0 auto;padding:24px 32px}

/* Info banners */
.info-banner{background:linear-gradient(135deg,rgba(99,102,241,0.08),rgba(139,92,246,0.05));border:1px solid rgba(99,102,241,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#a5b4fc;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(99,102,241,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#c4b5fd}

/* Stats */
.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#6366f1,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.75rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}

/* Sections */
.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:20px}

/* Tables */
table{width:100%;border-collapse:collapse;font-size:0.82rem}
th{text-align:left;padding:10px 12px;color:#666;border-bottom:1px solid rgba(255,255,255,0.08);font-weight:600;font-size:0.72rem;text-transform:uppercase;letter-spacing:0.5px}
td{padding:10px 12px;border-bottom:1px solid rgba(255,255,255,0.04)}
tr:hover td{background:rgba(255,255,255,0.015)}
.badge{padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:600;display:inline-block;margin:1px 2px}
.badge-admin{background:rgba(239,68,68,0.12);color:#f87171}
.badge-user{background:rgba(99,102,241,0.12);color:#818cf8}

/* Code blocks */
pre{background:rgba(0,0,0,0.3);padding:16px;border-radius:12px;font-size:0.78rem;overflow-x:auto;font-family:'JetBrains Mono',monospace;line-height:1.7;border:1px solid rgba(255,255,255,0.04)}
.json-key{color:#c084fc}
.json-str{color:#6ee7b7}
.json-num{color:#fbbf24}
.json-bool{color:#f472b6}

/* Token detail card */
.token-detail{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}
.td-item{background:rgba(0,0,0,0.2);border-radius:10px;padding:12px 16px}
.td-label{font-size:0.68rem;color:#666;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px}
.td-value{font-size:0.88rem;font-weight:600;font-family:'JetBrains Mono',monospace;word-break:break-all}
.td-value.highlight{color:#a5b4fc}

/* Tabs */
.tabs{display:flex;gap:6px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06);padding-bottom:12px}
.tab{padding:6px 16px;background:none;border:1px solid rgba(255,255,255,0.06);border-radius:8px;color:#888;font-family:'Inter',sans-serif;font-size:0.78rem;cursor:pointer;transition:0.2s}
.tab:hover{color:#e0e0e0;border-color:rgba(255,255,255,0.15)}
.tab.active{background:rgba(99,102,241,0.12);border-color:rgba(99,102,241,0.3);color:#a5b4fc}
.tab-content{display:none}.tab-content.active{display:block}

/* Flowchart */
.flow{display:flex;align-items:center;justify-content:center;gap:12px;padding:20px;flex-wrap:wrap}
.flow-step{background:rgba(99,102,241,0.06);border:1px solid rgba(99,102,241,0.15);border-radius:12px;padding:14px 18px;text-align:center;min-width:140px}
.flow-step .num{font-size:0.68rem;color:#6366f1;font-weight:700;margin-bottom:4px}
.flow-step .label{font-size:0.78rem;font-weight:600}
.flow-step .detail{font-size:0.68rem;color:#666;margin-top:4px}
.flow-arr{color:#444;font-size:1.2rem}

/* Refresh */
.refresh{background:linear-gradient(135deg,#6366f1,#8b5cf6);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}

/* JWKS log */
.log-entry{font-size:0.78rem;padding:6px 0;border-bottom:1px solid rgba(255,255,255,0.03);display:flex;gap:12px;align-items:center}
.log-time{color:#666;font-family:'JetBrains Mono',monospace;font-size:0.72rem;min-width:80px}
.log-badge{padding:2px 8px;border-radius:6px;font-size:0.68rem;font-weight:600;background:rgba(16,185,129,0.12);color:#34d399}

@media(max-width:900px){.grid{grid-template-columns:1fr}.token-detail{grid-template-columns:1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>🔐 Identity Provider Console</h1>
      <p class="subtitle">OIDC/OAuth2 Token Issuance & Key Management</p>
    </div>
    <button class="refresh" onclick="loadData()">↻ Refresh Data</button>
  </div>
</div>
<div class="container">

<!-- What is an IdP -->
<div class="info-banner">
  <h3>📘 What is an Identity Provider (IdP)?</h3>
  <p>An Identity Provider authenticates users and issues <strong>signed JWT access tokens</strong>. The token contains <strong>claims</strong> (user info, roles, permissions) and is signed with a <strong>private RSA key</strong>. Anyone (like the API Gateway) can verify the token's authenticity by checking the signature with the <strong>public key</strong> — published at the <code>/.well-known/jwks.json</code> endpoint. This is the foundation of <strong>OAuth 2.0 / OpenID Connect (OIDC)</strong>.</p>
</div>

<!-- How it works flow -->
<div class="section">
  <h2>🔄 How Authentication Works</h2>
  <p class="desc">Step-by-step flow from login to token issuance. The IdP never shares the private key — only the public key is exposed.</p>
  <div class="flow">
    <div class="flow-step"><div class="num">STEP 1</div><div class="label">User sends credentials</div><div class="detail">POST /auth/login<br>{username, password}</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 2</div><div class="label">IdP validates credentials</div><div class="detail">Check against<br>user database</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 3</div><div class="label">IdP creates JWT claims</div><div class="detail">sub, email, roles,<br>iss, aud, exp</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 4</div><div class="label">IdP signs with Private Key</div><div class="detail">RS256 algorithm<br>RSA-SHA256 signature</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 5</div><div class="label">Returns JWT to browser</div><div class="detail">access_token +<br>token_type: Bearer</div></div>
  </div>
</div>

<!-- Stats -->
<div class="stats" id="stats"></div>

<!-- Tabs -->
<div class="tabs">
  <button class="tab active" onclick="switchTab('tokens')">🎫 Tokens Issued</button>
  <button class="tab" onclick="switchTab('oidc')">📡 OIDC Discovery</button>
  <button class="tab" onclick="switchTab('jwks')">🔑 JWKS / Keys</button>
  <button class="tab" onclick="switchTab('users')">👥 Users</button>
  <button class="tab" onclick="switchTab('jwkslog')">📋 JWKS Fetch Log</button>
</div>

<!-- Tokens Tab -->
<div class="tab-content active" id="tab-tokens">
  <div class="section">
    <h2>🎫 Issued Access Tokens</h2>
    <p class="desc">Every time a user logs in, the IdP creates a new JWT token signed with the RSA private key. Below you can see each token's claims, the algorithm used, and the full raw JWT.</p>
    <div id="tokensList"></div>
  </div>
</div>

<!-- OIDC Tab -->
<div class="tab-content" id="tab-oidc">
  <div class="section">
    <h2>📡 OpenID Connect Discovery Document</h2>
    <p class="desc">The OIDC discovery endpoint (<code>/.well-known/openid-configuration</code>) tells clients where to find endpoints and what algorithms are supported. The API Gateway reads this to know where to fetch JWKS for token verification.</p>
    <pre id="oidcDoc"></pre>
  </div>
</div>

<!-- JWKS Tab -->
<div class="tab-content" id="tab-jwks">
  <div class="grid">
    <div class="section">
      <h2>🔑 JWKS Public Key</h2>
      <p class="desc">This is the <strong>JSON Web Key Set</strong> published at <code>/.well-known/jwks.json</code>. The API Gateway fetches this to verify JWT signatures. It contains the <strong>public key</strong> only — the private key never leaves the IdP.</p>
      <pre id="jwksDoc"></pre>
    </div>
    <div class="section">
      <h2>🔍 Key Components Explained</h2>
      <p class="desc">Each field in the JWK has a specific meaning in RSA cryptography:</p>
      <div id="keyExplainer"></div>
    </div>
  </div>
</div>

<!-- Users Tab -->
<div class="tab-content" id="tab-users">
  <div class="grid">
    <div class="section">
      <h2>👥 Registered Users</h2>
      <p class="desc">These are the user accounts stored in the IdP. In production, this would be a database or LDAP directory.</p>
      <div id="usersTable"></div>
    </div>
    <div class="section">
      <h2>🟢 Active Sessions</h2>
      <p class="desc">Users with a currently valid (non-expired) token. Sessions are tracked by the last token issued.</p>
      <div id="sessionsTable"></div>
    </div>
  </div>
</div>

<!-- JWKS Log Tab -->
<div class="tab-content" id="tab-jwkslog">
  <div class="section">
    <h2>📋 JWKS Fetch Log</h2>
    <p class="desc">Every time the API Gateway needs to verify a token, it fetches the public key from <code>/.well-known/jwks.json</code>. This log shows who fetched the JWKS and when — you'll see entries from the Gateway each time it validates a token.</p>
    <div id="jwksLog"></div>
  </div>
</div>

</div>

<script>
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => {
    const tabs = ['tokens','oidc','jwks','users','jwkslog'];
    t.classList.toggle('active', tabs[i] === name);
  });
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
}

function syntaxHL(json) {
  return JSON.stringify(json, null, 2)
    .replace(/("\\w+")(\\s*:)/g, '<span class="json-key">$1</span>$2')
    .replace(/: (".*?")/g, ': <span class="json-str">$1</span>')
    .replace(/: (\\d+)/g, ': <span class="json-num">$1</span>')
    .replace(/: (true|false)/g, ': <span class="json-bool">$1</span>');
}

async function loadData() {
  try {
    const r = await fetch('/admin/api/sessions');
    const d = await r.json();

    // Stats
    document.getElementById('stats').innerHTML =
      ['Tokens Issued:'+d.issuedTokens.length, 'Active Sessions:'+d.activeSessions.length,
       'Registered Users:'+d.users.length, 'Uptime:'+Math.floor(d.serverInfo.uptime)+'s',
       'JWKS Fetches:'+d.jwksLog.length].map(s => {
        const [l,v] = s.split(':');
        return '<div class="stat"><div class="stat-num">'+v+'</div><div class="stat-label">'+l+'</div></div>';
      }).join('');

    // OIDC
    document.getElementById('oidcDoc').innerHTML = syntaxHL(d.oidcConfig);

    // JWKS
    document.getElementById('jwksDoc').innerHTML = syntaxHL(d.jwks);

    // Key explainer
    const k = d.jwks.keys[0];
    const explainer = [
      ['kty', k.kty, 'Key Type — RSA indicates an RSA asymmetric key pair'],
      ['n', (k.n||'').substring(0,40)+'...', 'Modulus — The large number that is part of the RSA public key (Base64url encoded)'],
      ['e', k.e, 'Exponent — The public exponent, typically 65537 (AQAB in Base64url)'],
      ['kid', k.kid, 'Key ID — Unique identifier so the Gateway knows which key to use for verification'],
      ['alg', k.alg, 'Algorithm — RS256 means RSA signature with SHA-256 hash'],
      ['use', k.use, 'Usage — "sig" means this key is for signature verification, not encryption'],
    ];
    document.getElementById('keyExplainer').innerHTML = '<table><tr><th>Field</th><th>Value</th><th>Explanation</th></tr>' +
      explainer.map(([f,v,x]) => '<tr><td style="font-family:JetBrains Mono;color:#c084fc;font-weight:600">'+f+'</td><td style="font-family:JetBrains Mono;font-size:0.75rem;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+v+'">'+v+'</td><td style="color:#888;font-size:0.78rem">'+x+'</td></tr>').join('')
      + '</table>';

    // Tokens
    if (d.issuedTokens.length === 0) {
      document.getElementById('tokensList').innerHTML = '<p style="color:#555;padding:20px;text-align:center">No tokens issued yet. Log in via the frontend to see tokens appear here.</p>';
    } else {
      document.getElementById('tokensList').innerHTML = d.issuedTokens.slice().reverse().map((t, i) => {
        const parts = t.rawToken ? t.rawToken.split('.') : ['','',''];
        return '<div style="margin-bottom:20px;background:rgba(0,0,0,0.15);border-radius:12px;padding:20px;border:1px solid rgba(255,255,255,0.04)">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px"><strong style="color:#a5b4fc">Token #'+(d.issuedTokens.length - i)+'</strong><span style="color:#666;font-size:0.75rem">'+t.username+' • '+new Date(t.issuedAt).toLocaleString()+'</span></div>' +
          '<div class="token-detail">' +
            '<div class="td-item"><div class="td-label">Subject (sub)</div><div class="td-value">'+t.claims.sub+'</div></div>' +
            '<div class="td-item"><div class="td-label">Username</div><div class="td-value">'+t.claims.username+'</div></div>' +
            '<div class="td-item"><div class="td-label">Email</div><div class="td-value">'+t.claims.email+'</div></div>' +
            '<div class="td-item"><div class="td-label">Roles</div><div class="td-value">'+t.claims.roles.map(r=>'<span class="badge badge-'+r+'">'+r+'</span>').join(' ')+'</div></div>' +
            '<div class="td-item"><div class="td-label">Issuer (iss)</div><div class="td-value highlight">'+t.claims.iss+'</div></div>' +
            '<div class="td-item"><div class="td-label">Audience (aud)</div><div class="td-value highlight">'+t.claims.aud+'</div></div>' +
            '<div class="td-item"><div class="td-label">Issued At (iat)</div><div class="td-value">'+new Date(t.claims.iat * 1000).toLocaleString()+'</div></div>' +
            '<div class="td-item"><div class="td-label">Expires (exp)</div><div class="td-value">'+new Date(t.claims.exp * 1000).toLocaleString()+'</div></div>' +
            '<div class="td-item"><div class="td-label">Algorithm</div><div class="td-value highlight">'+t.algorithm+'</div></div>' +
            '<div class="td-item"><div class="td-label">Key ID (kid)</div><div class="td-value highlight">'+t.keyId+'</div></div>' +
            '<div class="td-item"><div class="td-label">JWT ID (jti)</div><div class="td-value" style="font-size:0.72rem">'+t.claims.jti+'</div></div>' +
            '<div class="td-item"><div class="td-label">Token Type</div><div class="td-value">Bearer</div></div>' +
          '</div>' +
          '<details style="margin-top:12px"><summary style="color:#666;font-size:0.78rem;cursor:pointer">View Raw JWT (3 parts: header.payload.signature)</summary>' +
          '<div style="margin-top:8px;font-family:JetBrains Mono;font-size:0.7rem;line-height:1.8">' +
            '<div style="margin-bottom:4px"><span style="color:#f472b6;font-weight:600">Header:</span> <span style="color:#f472b6;word-break:break-all">'+(parts[0]||'')+'</span></div>' +
            '<div style="margin-bottom:4px"><span style="color:#a78bfa;font-weight:600">Payload:</span> <span style="color:#a78bfa;word-break:break-all">'+(parts[1]||'')+'</span></div>' +
            '<div><span style="color:#6ee7b7;font-weight:600">Signature:</span> <span style="color:#6ee7b7;word-break:break-all">'+(parts[2]||'')+'</span></div>' +
          '</div></details>' +
        '</div>';
      }).join('');
    }

    // Users
    document.getElementById('usersTable').innerHTML = '<table><tr><th>ID</th><th>Username</th><th>Email</th><th>Roles</th></tr>'+
      d.users.map(u => '<tr><td>'+u.id+'</td><td style="font-weight:600">'+u.username+'</td><td>'+u.email+'</td><td>'+u.roles.map(r=>'<span class="badge badge-'+r+'">'+r+'</span>').join(' ')+'</td></tr>').join('')+'</table>';

    // Sessions
    if (d.activeSessions.length) {
      document.getElementById('sessionsTable').innerHTML = '<table><tr><th>User</th><th>Email</th><th>Last Activity</th><th>Expires</th></tr>'+
        d.activeSessions.map(s => '<tr><td style="font-weight:600">'+s.username+'</td><td>'+s.email+'</td><td>'+new Date(s.lastActivity).toLocaleString()+'</td><td>'+new Date(s.expiresAt).toLocaleString()+'</td></tr>').join('')+'</table>';
    } else {
      document.getElementById('sessionsTable').innerHTML = '<p style="color:#555;padding:20px;text-align:center">No active sessions</p>';
    }

    // JWKS Log
    if (d.jwksLog.length) {
      document.getElementById('jwksLog').innerHTML = d.jwksLog.slice().reverse().map(l =>
        '<div class="log-entry"><span class="log-time">'+new Date(l.time).toLocaleTimeString()+'</span><span class="log-badge">'+l.action+'</span><span style="color:#888;font-size:0.78rem">from '+l.source+'</span></div>'
      ).join('');
    } else {
      document.getElementById('jwksLog').innerHTML = '<p style="color:#555;padding:20px;text-align:center">No JWKS fetches yet. The API Gateway will fetch JWKS when it needs to verify a token.</p>';
    }
  } catch(e){ console.error(e); }
}
loadData(); setInterval(loadData, 5000);
</script>
</body></html>`;
}

// ── Start ──────────────────────────────────────────────────
initKeys().then(() => {
  app.listen(PORT, () => console.log('🔐 Identity Provider running at http://localhost:' + PORT));
  console.log('   Admin dashboard: http://localhost:' + PORT + '/admin');
  console.log('   JWKS endpoint:   http://localhost:' + PORT + '/.well-known/jwks.json');
});

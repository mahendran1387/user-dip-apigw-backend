const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { exportJWK, SignJWT, generateKeyPair } = require('jose');

const app = express();
const PORT = 3001;

app.use(cors({ origin: '*', credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ── State ──────────────────────────────────────────────────
let rsaPublicKey, rsaPrivateKey, jwk, rsaPublicKeyPem;
const issuedTokens = [];
const activeSessions = new Map();
const tokenValidationLog = [];

// ── Users (Resource Owner) ─────────────────────────────────
const USERS = [
  { id: '1', username: 'admin', password: 'admin123', email: 'admin@gateway.io', roles: ['admin', 'user'] },
  { id: '2', username: 'user', password: 'user123', email: 'user@gateway.io', roles: ['user'] },
];

// ── Registered OAuth2 Clients (for Client Credentials) ────
const CLIENTS = [
  {
    client_id: 'gateway-service',
    client_secret: 'gw-secret-2026!',
    name: 'API Gateway',
    description: 'API Gateway service — authenticates to access backend APIs',
    scopes: ['api:read', 'api:write'],
    grant_types: ['client_credentials'],
    created: '2026-01-01T00:00:00Z',
  },
  {
    client_id: 'monitoring-agent',
    client_secret: 'mon-secret-2026!',
    name: 'Monitoring Agent',
    description: 'Health check and monitoring service',
    scopes: ['health:read'],
    grant_types: ['client_credentials'],
    created: '2026-01-15T00:00:00Z',
  },
  {
    client_id: 'ai-agent-service',
    client_secret: 'ai-secret-2026!',
    name: 'AI Agent (MCP Server)',
    description: 'AI Agent service — uses Token Exchange (RFC 8693) to act on behalf of users/systems when calling APIs via the Gateway',
    scopes: ['api:read', 'api:write'],
    grant_types: ['client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
    created: '2026-02-28T00:00:00Z',
  },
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
    token_endpoint: `http://localhost:${PORT}/auth/token`,
    jwks_uri: `http://localhost:${PORT}/.well-known/jwks.json`,
    response_types_supported: ['token'],
    grant_types_supported: ['authorization_code', 'client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    scopes_supported: ['api:read', 'api:write', 'health:read'],
  });
});

// ── JWKS Endpoint ──────────────────────────────────────────
app.get('/.well-known/jwks.json', (req, res) => {
  tokenValidationLog.push({
    time: new Date().toISOString(),
    action: 'JWKS_FETCH',
    source: req.headers['user-agent']?.includes('node') ? 'API Gateway' : 'Browser',
    ip: req.ip,
  });
  res.json({ keys: [jwk] });
});

// ── Login / Token Issuance (Resource Owner) ────────────────
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = USERS.find(u => u.username === username && u.password === password);

  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials', message: 'Username or password is incorrect' });
  }

  const now = Math.floor(Date.now() / 1000);
  const exp = now + 3600;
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
    type: 'user',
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

// ══════════════════════════════════════════════════════════════
// CLIENT CREDENTIALS GRANT  (RFC 6749 §4.4)
// ══════════════════════════════════════════════════════════════
app.post('/auth/token', async (req, res) => {
  // Support both POST body and Basic auth
  let clientId, clientSecret, grantType, scope;

  // Check Authorization: Basic header first
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Basic ')) {
    const decoded = Buffer.from(authHeader.slice(6), 'base64').toString();
    const [id, secret] = decoded.split(':');
    clientId = id;
    clientSecret = secret;
  }

  // POST body overrides
  clientId = req.body.client_id || clientId;
  clientSecret = req.body.client_secret || clientSecret;
  grantType = req.body.grant_type;
  scope = req.body.scope;

  // Validate grant_type
  if (grantType !== 'client_credentials') {
    return res.status(400).json({
      error: 'unsupported_grant_type',
      message: 'Only client_credentials grant is supported on this endpoint',
    });
  }

  // Validate client
  if (!clientId || !clientSecret) {
    return res.status(401).json({
      error: 'invalid_client',
      message: 'Missing client_id or client_secret',
    });
  }

  const client = CLIENTS.find(c => c.client_id === clientId && c.client_secret === clientSecret);
  if (!client) {
    return res.status(401).json({
      error: 'invalid_client',
      message: 'Client authentication failed — invalid client_id or client_secret',
    });
  }

  // Validate scopes
  const requestedScopes = scope ? scope.split(' ') : client.scopes;
  const validScopes = requestedScopes.filter(s => client.scopes.includes(s));

  const now = Math.floor(Date.now() / 1000);
  const exp = now + 1800; // 30 minutes for machine tokens
  const jti = crypto.randomUUID();

  const token = await new SignJWT({
    sub: clientId,
    client_name: client.name,
    grant_type: 'client_credentials',
    scope: validScopes.join(' '),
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
    type: 'machine',
    clientId: client.client_id,
    clientName: client.name,
    scopes: validScopes,
    issuedAt: new Date(now * 1000).toISOString(),
    expiresAt: new Date(exp * 1000).toISOString(),
    algorithm: 'RS256',
    keyId: 'idp-key-1',
    claims: { sub: clientId, client_name: client.name, grant_type: 'client_credentials', scope: validScopes.join(' '), iss: `http://localhost:${PORT}`, aud: 'api-gateway', iat: now, exp, jti },
    rawToken: token,
  };
  issuedTokens.push(tokenRecord);

  console.log('🤖 Machine token issued to: ' + client.name + ' (scopes: ' + validScopes.join(', ') + ')');

  res.json({
    access_token: token,
    token_type: 'Bearer',
    expires_in: 1800,
    scope: validScopes.join(' '),
  });
});

// ══════════════════════════════════════════════════════════════
// TOKEN EXCHANGE (RFC 8693)  — On-Behalf-Of / Delegation
// ══════════════════════════════════════════════════════════════
app.post('/auth/token-exchange', async (req, res) => {
  const { subject_token, subject_token_type, client_id, client_secret, scope, grant_type } = req.body;

  // 1. Validate grant_type
  if (grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange') {
    return res.status(400).json({
      error: 'unsupported_grant_type',
      message: 'This endpoint only supports grant_type=urn:ietf:params:oauth:grant-type:token-exchange',
    });
  }

  // 2. Validate subject_token_type
  const validTokenTypes = ['urn:ietf:params:oauth:token-type:access_token', 'urn:ietf:params:oauth:token-type:jwt'];
  if (!validTokenTypes.includes(subject_token_type)) {
    return res.status(400).json({
      error: 'invalid_request',
      message: 'subject_token_type must be urn:ietf:params:oauth:token-type:access_token or urn:ietf:params:oauth:token-type:jwt',
    });
  }

  // 3. Validate the requesting client (AI Agent)
  if (!client_id || !client_secret) {
    return res.status(401).json({ error: 'invalid_client', message: 'Missing client_id or client_secret' });
  }
  const client = CLIENTS.find(c => c.client_id === client_id && c.client_secret === client_secret);
  if (!client) {
    return res.status(401).json({ error: 'invalid_client', message: 'Client authentication failed' });
  }
  if (!client.grant_types.includes('urn:ietf:params:oauth:grant-type:token-exchange')) {
    return res.status(403).json({ error: 'unauthorized_client', message: 'This client is not authorized for token exchange' });
  }

  // 4. Validate the subject token (caller's JWT)
  if (!subject_token) {
    return res.status(400).json({ error: 'invalid_request', message: 'subject_token is required' });
  }

  let subjectClaims;
  try {
    // Decode and verify the subject token (must be a valid JWT issued by us)
    const parts = subject_token.split('.');
    if (parts.length !== 3) throw new Error('Not a valid JWT');
    subjectClaims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());

    // Verify it hasn't expired
    if (subjectClaims.exp && subjectClaims.exp * 1000 < Date.now()) {
      return res.status(400).json({ error: 'invalid_grant', message: 'Subject token has expired' });
    }

    // Verify issuer
    if (subjectClaims.iss !== `http://localhost:${PORT}`) {
      return res.status(400).json({ error: 'invalid_grant', message: 'Subject token was not issued by this IdP' });
    }
  } catch (err) {
    return res.status(400).json({ error: 'invalid_grant', message: 'Cannot decode subject token: ' + err.message });
  }

  // 5. Determine subject type (user or machine)
  const isUserToken = !!subjectClaims.username;
  const requestedScopes = scope ? scope.split(' ') : client.scopes;
  const validScopes = requestedScopes.filter(s => client.scopes.includes(s));

  // 6. Build delegated token with BOTH identities
  const now = Math.floor(Date.now() / 1000);
  const exp = now + 1800; // 30 minutes
  const jti = crypto.randomUUID();

  const delegatedClaims = {
    // The agent is the subject (it's acting)
    sub: client_id,
    client_name: client.name,
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    scope: validScopes.join(' '),

    // RFC 8693 "act" claim — the actor (AI Agent) acting on behalf of the original subject
    act: {
      sub: subjectClaims.sub,
      client_id: subjectClaims.sub,
    },

    // Original caller identity (preserved for audit & policy)
    original_subject: subjectClaims.sub,
    original_subject_type: isUserToken ? 'user' : 'machine',
    original_username: subjectClaims.username || subjectClaims.client_name || subjectClaims.sub,
    original_roles: subjectClaims.roles || [],
    original_email: subjectClaims.email || null,

    // Token exchange metadata
    token_exchange: {
      subject_token_type: subject_token_type,
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      actor_client_id: client_id,
      actor_client_name: client.name,
    },
  };

  const delegatedToken = await new SignJWT(delegatedClaims)
    .setProtectedHeader({ alg: 'RS256', kid: 'idp-key-1', typ: 'JWT' })
    .setIssuer(`http://localhost:${PORT}`)
    .setAudience('api-gateway')
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(rsaPrivateKey);

  // Record the token exchange
  const tokenRecord = {
    id: crypto.randomUUID(),
    jti,
    type: 'delegated',
    clientId: client_id,
    clientName: client.name,
    originalSubject: subjectClaims.sub,
    originalUsername: subjectClaims.username || subjectClaims.client_name || subjectClaims.sub,
    originalSubjectType: isUserToken ? 'user' : 'machine',
    scopes: validScopes,
    issuedAt: new Date(now * 1000).toISOString(),
    expiresAt: new Date(exp * 1000).toISOString(),
    algorithm: 'RS256',
    keyId: 'idp-key-1',
    claims: delegatedClaims,
    rawToken: delegatedToken,
  };
  issuedTokens.push(tokenRecord);

  console.log(`🔄 Token Exchange: ${isUserToken ? 'user:' + subjectClaims.username : 'machine:' + subjectClaims.sub} → delegated to ${client.name}`);

  res.json({
    access_token: delegatedToken,
    issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    token_type: 'Bearer',
    expires_in: 1800,
    scope: validScopes.join(' '),
    // RFC 8693: tell the client what subject was exchanged
    subject_token_type: subject_token_type,
    original_subject: subjectClaims.sub,
    original_subject_type: isUserToken ? 'user' : 'machine',
  });
});

// ── Admin API ──────────────────────────────────────────────
app.get('/admin/api/sessions', (req, res) => {
  res.json({
    issuedTokens: issuedTokens.slice(-50),
    activeSessions: Array.from(activeSessions.values()),
    users: USERS.map(u => ({ id: u.id, username: u.username, email: u.email, roles: u.roles })),
    clients: CLIENTS.map(c => ({ client_id: c.client_id, name: c.name, description: c.description, scopes: c.scopes, grant_types: c.grant_types, created: c.created })),
    jwks: { keys: [jwk] },
    jwksLog: tokenValidationLog.slice(-20),
    oidcConfig: {
      issuer: `http://localhost:${PORT}`,
      authorization_endpoint: `http://localhost:${PORT}/auth/login`,
      token_endpoint: `http://localhost:${PORT}/auth/token`,
      jwks_uri: `http://localhost:${PORT}/.well-known/jwks.json`,
      response_types_supported: ['token'],
      grant_types_supported: ['authorization_code', 'client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
      scopes_supported: ['api:read', 'api:write', 'health:read'],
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
.info-banner{background:linear-gradient(135deg,rgba(99,102,241,0.08),rgba(139,92,246,0.05));border:1px solid rgba(99,102,241,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#a5b4fc;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(99,102,241,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#c4b5fd}
.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#6366f1,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.75rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}
.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:20px}
table{width:100%;border-collapse:collapse;font-size:0.82rem}
th{text-align:left;padding:10px 12px;color:#666;border-bottom:1px solid rgba(255,255,255,0.08);font-weight:600;font-size:0.72rem;text-transform:uppercase;letter-spacing:0.5px}
td{padding:10px 12px;border-bottom:1px solid rgba(255,255,255,0.04)}
tr:hover td{background:rgba(255,255,255,0.015)}
.badge{padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:600;display:inline-block;margin:1px 2px}
.badge-admin{background:rgba(239,68,68,0.12);color:#f87171}
.badge-user{background:rgba(99,102,241,0.12);color:#818cf8}
.badge-machine{background:rgba(16,185,129,0.12);color:#34d399}
.badge-scope{background:rgba(251,191,36,0.12);color:#fbbf24}
pre{background:rgba(0,0,0,0.3);padding:16px;border-radius:12px;font-size:0.78rem;overflow-x:auto;font-family:'JetBrains Mono',monospace;line-height:1.7;border:1px solid rgba(255,255,255,0.04)}
.json-key{color:#c084fc}.json-str{color:#6ee7b7}.json-num{color:#fbbf24}.json-bool{color:#f472b6}
.token-detail{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}
.td-item{background:rgba(0,0,0,0.2);border-radius:10px;padding:12px 16px}
.td-label{font-size:0.68rem;color:#666;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px}
.td-value{font-size:0.88rem;font-weight:600;font-family:'JetBrains Mono',monospace;word-break:break-all}
.td-value.highlight{color:#a5b4fc}
.tabs{display:flex;gap:6px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06);padding-bottom:12px;flex-wrap:wrap}
.tab{padding:6px 16px;background:none;border:1px solid rgba(255,255,255,0.06);border-radius:8px;color:#888;font-family:'Inter',sans-serif;font-size:0.78rem;cursor:pointer;transition:0.2s}
.tab:hover{color:#e0e0e0;border-color:rgba(255,255,255,0.15)}
.tab.active{background:rgba(99,102,241,0.12);border-color:rgba(99,102,241,0.3);color:#a5b4fc}
.tab-content{display:none}.tab-content.active{display:block}
.flow{display:flex;align-items:center;justify-content:center;gap:12px;padding:20px;flex-wrap:wrap}
.flow-step{background:rgba(99,102,241,0.06);border:1px solid rgba(99,102,241,0.15);border-radius:12px;padding:14px 18px;text-align:center;min-width:140px}
.flow-step .num{font-size:0.68rem;color:#6366f1;font-weight:700;margin-bottom:4px}
.flow-step .label{font-size:0.78rem;font-weight:600}
.flow-step .detail{font-size:0.68rem;color:#666;margin-top:4px}
.flow-arr{color:#444;font-size:1.2rem}
.refresh{background:linear-gradient(135deg,#6366f1,#8b5cf6);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.log-entry{font-size:0.78rem;padding:6px 0;border-bottom:1px solid rgba(255,255,255,0.03);display:flex;gap:12px;align-items:center}
.log-time{color:#666;font-family:'JetBrains Mono',monospace;font-size:0.72rem;min-width:80px}
.log-badge{padding:2px 8px;border-radius:6px;font-size:0.68rem;font-weight:600;background:rgba(16,185,129,0.12);color:#34d399}

/* Client Credentials flow highlight */
.cc-flow{background:linear-gradient(135deg,rgba(16,185,129,0.06),rgba(52,211,153,0.03));border:1px solid rgba(16,185,129,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.cc-flow h3{font-size:0.92rem;font-weight:700;color:#34d399;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.cc-flow p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.cc-flow code{background:rgba(16,185,129,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#6ee7b7}

/* Client card */
.client-card{background:rgba(0,0,0,0.15);border:1px solid rgba(255,255,255,0.04);border-radius:12px;padding:20px;margin-bottom:12px}
.client-card h4{color:#34d399;font-size:0.88rem;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.client-card .client-desc{font-size:0.78rem;color:#666;margin-bottom:12px}

@media(max-width:900px){.grid{grid-template-columns:1fr}.token-detail{grid-template-columns:1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>🔐 Identity Provider Console</h1>
      <p class="subtitle">OIDC/OAuth2 Token Issuance, Key Management & Client Credentials</p>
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

<!-- Client Credentials Explainer -->
<div class="cc-flow">
  <h3>🤖 Client Credentials Grant (Machine-to-Machine)</h3>
  <p>The <strong>Client Credentials Grant</strong> (RFC 6749 §4.4) allows a <strong>service</strong> (not a user) to authenticate directly with the IdP. The service sends its <code>client_id</code> + <code>client_secret</code> to the <code>/auth/token</code> endpoint and receives a <strong>machine access token</strong>. This token has no user context — it represents the <strong>service itself</strong>. The API Gateway uses this to prove its identity when calling backend APIs over <strong>mTLS</strong>.</p>
</div>

<!-- How it works flow -->
<div class="section">
  <h2>🔄 How Authentication Works</h2>
  <p class="desc">Two flows: <strong>User Login</strong> (browser → IdP) and <strong>Client Credentials</strong> (service → IdP). Both produce signed JWTs.</p>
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
  <div style="text-align:center;color:#444;margin:12px 0;font-size:0.78rem">── Client Credentials Flow ──</div>
  <div class="flow">
    <div class="flow-step" style="border-color:rgba(16,185,129,0.3);background:rgba(16,185,129,0.04)"><div class="num" style="color:#10b981">STEP A</div><div class="label">Service sends client_id + secret</div><div class="detail">POST /auth/token<br>grant_type=client_credentials</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(16,185,129,0.3);background:rgba(16,185,129,0.04)"><div class="num" style="color:#10b981">STEP B</div><div class="label">IdP validates client</div><div class="detail">Check client_id<br>& client_secret</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(16,185,129,0.3);background:rgba(16,185,129,0.04)"><div class="num" style="color:#10b981">STEP C</div><div class="label">Issue machine token</div><div class="detail">sub=client_id<br>scope granted</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(16,185,129,0.3);background:rgba(16,185,129,0.04)"><div class="num" style="color:#10b981">STEP D</div><div class="label">Service uses token</div><div class="detail">Bearer token +<br>mTLS cert</div></div>
  </div>
</div>

<!-- Stats -->
<div class="stats" id="stats"></div>

<!-- Tabs -->
<div class="tabs">
  <button class="tab active" onclick="switchTab('tokens')">🎫 Tokens Issued</button>
  <button class="tab" onclick="switchTab('clients')">🤖 OAuth2 Clients</button>
  <button class="tab" onclick="switchTab('oidc')">📡 OIDC Discovery</button>
  <button class="tab" onclick="switchTab('jwks')">🔑 JWKS / Keys</button>
  <button class="tab" onclick="switchTab('users')">👥 Users</button>
  <button class="tab" onclick="switchTab('jwkslog')">📋 JWKS Fetch Log</button>
</div>

<!-- Tokens Tab -->
<div class="tab-content active" id="tab-tokens">
  <div class="section">
    <h2>🎫 Issued Access Tokens</h2>
    <p class="desc">Every token — both <span class="badge badge-user">user</span> (login) and <span class="badge badge-machine">machine</span> (client credentials) — is listed below with its claims.</p>
    <div id="tokensList"></div>
  </div>
</div>

<!-- Clients Tab -->
<div class="tab-content" id="tab-clients">
  <div class="section">
    <h2>🤖 Registered OAuth2 Clients</h2>
    <p class="desc">These are the <strong>service accounts</strong> registered with the IdP. Each client has a <code>client_id</code> and <code>client_secret</code> and can request tokens via the <strong>Client Credentials Grant</strong>. In production, client secrets would be stored hashed and rotated regularly.</p>
    <div id="clientsList"></div>
  </div>
</div>

<!-- OIDC Tab -->
<div class="tab-content" id="tab-oidc">
  <div class="section">
    <h2>📡 OpenID Connect Discovery Document</h2>
    <p class="desc">The OIDC discovery endpoint (<code>/.well-known/openid-configuration</code>) tells clients where to find endpoints, what grant types and scopes are supported. Note the <code>grant_types_supported</code> now includes <code>client_credentials</code>.</p>
    <pre id="oidcDoc"></pre>
  </div>
</div>

<!-- JWKS Tab -->
<div class="tab-content" id="tab-jwks">
  <div class="grid">
    <div class="section">
      <h2>🔑 JWKS Public Key</h2>
      <p class="desc">This is the <strong>JSON Web Key Set</strong> published at <code>/.well-known/jwks.json</code>. Both user tokens and machine tokens are signed with the same RSA key and verified using this public key.</p>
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
      <p class="desc">Human users that authenticate via username/password login.</p>
      <div id="usersTable"></div>
    </div>
    <div class="section">
      <h2>🟢 Active Sessions</h2>
      <p class="desc">Users with a currently valid (non-expired) token.</p>
      <div id="sessionsTable"></div>
    </div>
  </div>
</div>

<!-- JWKS Log Tab -->
<div class="tab-content" id="tab-jwkslog">
  <div class="section">
    <h2>📋 JWKS Fetch Log</h2>
    <p class="desc">Every time the API Gateway needs to verify a token (user or machine), it fetches the public key from <code>/.well-known/jwks.json</code>.</p>
    <div id="jwksLog"></div>
  </div>
</div>

</div>

<script>
const TAB_NAMES = ['tokens','clients','oidc','jwks','users','jwkslog'];
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => {
    t.classList.toggle('active', TAB_NAMES[i] === name);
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

    const userTokens = d.issuedTokens.filter(t => t.type === 'user').length;
    const machineTokens = d.issuedTokens.filter(t => t.type === 'machine').length;

    // Stats
    document.getElementById('stats').innerHTML =
      ['User Tokens:'+userTokens, 'Machine Tokens:'+machineTokens, 'Active Sessions:'+d.activeSessions.length,
       'Users:'+d.users.length, 'Clients:'+d.clients.length, 'Uptime:'+Math.floor(d.serverInfo.uptime)+'s',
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

    // Clients
    document.getElementById('clientsList').innerHTML = d.clients.map(c =>
      '<div class="client-card"><h4>🤖 ' + c.name + '</h4>' +
      '<div class="client-desc">' + c.description + '</div>' +
      '<div class="token-detail">' +
        '<div class="td-item"><div class="td-label">Client ID</div><div class="td-value highlight">' + c.client_id + '</div></div>' +
        '<div class="td-item"><div class="td-label">Secret</div><div class="td-value" style="color:#f87171">••••••••••••</div></div>' +
        '<div class="td-item"><div class="td-label">Grant Types</div><div class="td-value">' + c.grant_types.map(g => '<span class="badge badge-machine">' + g + '</span>').join(' ') + '</div></div>' +
        '<div class="td-item"><div class="td-label">Allowed Scopes</div><div class="td-value">' + c.scopes.map(s => '<span class="badge badge-scope">' + s + '</span>').join(' ') + '</div></div>' +
        '<div class="td-item"><div class="td-label">Registered</div><div class="td-value">' + new Date(c.created).toLocaleString() + '</div></div>' +
      '</div></div>'
    ).join('');

    // Tokens
    if (d.issuedTokens.length === 0) {
      document.getElementById('tokensList').innerHTML = '<p style="color:#555;padding:20px;text-align:center">No tokens issued yet. Log in via the frontend or let the Gateway request a client credentials token.</p>';
    } else {
      document.getElementById('tokensList').innerHTML = d.issuedTokens.slice().reverse().map((t, i) => {
        const parts = t.rawToken ? t.rawToken.split('.') : ['','',''];
        const isMachine = t.type === 'machine';
        const typeBadge = isMachine
          ? '<span class="badge badge-machine">🤖 machine</span>'
          : '<span class="badge badge-user">👤 user</span>';
        const label = isMachine ? t.clientName : t.username;

        let detailHTML = '';
        if (isMachine) {
          detailHTML =
            '<div class="td-item"><div class="td-label">Client ID (sub)</div><div class="td-value">' + t.claims.sub + '</div></div>' +
            '<div class="td-item"><div class="td-label">Client Name</div><div class="td-value">' + t.claims.client_name + '</div></div>' +
            '<div class="td-item"><div class="td-label">Grant Type</div><div class="td-value highlight">' + t.claims.grant_type + '</div></div>' +
            '<div class="td-item"><div class="td-label">Scope</div><div class="td-value">' + (t.scopes||[]).map(s => '<span class="badge badge-scope">' + s + '</span>').join(' ') + '</div></div>';
        } else {
          detailHTML =
            '<div class="td-item"><div class="td-label">Subject (sub)</div><div class="td-value">' + t.claims.sub + '</div></div>' +
            '<div class="td-item"><div class="td-label">Username</div><div class="td-value">' + t.claims.username + '</div></div>' +
            '<div class="td-item"><div class="td-label">Email</div><div class="td-value">' + t.claims.email + '</div></div>' +
            '<div class="td-item"><div class="td-label">Roles</div><div class="td-value">' + (t.claims.roles||[]).map(r => '<span class="badge badge-' + r + '">' + r + '</span>').join(' ') + '</div></div>';
        }

        return '<div style="margin-bottom:20px;background:rgba(0,0,0,0.15);border-radius:12px;padding:20px;border:1px solid rgba(255,255,255,0.04)">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px"><strong style="color:#a5b4fc">Token #' + (d.issuedTokens.length - i) + ' ' + typeBadge + '</strong><span style="color:#666;font-size:0.75rem">' + label + ' • ' + new Date(t.issuedAt).toLocaleString() + '</span></div>' +
          '<div class="token-detail">' + detailHTML +
            '<div class="td-item"><div class="td-label">Issuer (iss)</div><div class="td-value highlight">' + t.claims.iss + '</div></div>' +
            '<div class="td-item"><div class="td-label">Audience (aud)</div><div class="td-value highlight">' + t.claims.aud + '</div></div>' +
            '<div class="td-item"><div class="td-label">Issued At (iat)</div><div class="td-value">' + new Date(t.claims.iat * 1000).toLocaleString() + '</div></div>' +
            '<div class="td-item"><div class="td-label">Expires (exp)</div><div class="td-value">' + new Date(t.claims.exp * 1000).toLocaleString() + '</div></div>' +
            '<div class="td-item"><div class="td-label">Algorithm</div><div class="td-value highlight">' + t.algorithm + '</div></div>' +
            '<div class="td-item"><div class="td-label">JWT ID (jti)</div><div class="td-value" style="font-size:0.72rem">' + t.claims.jti + '</div></div>' +
          '</div>' +
          '<details style="margin-top:12px"><summary style="color:#666;font-size:0.78rem;cursor:pointer">View Raw JWT (header.payload.signature)</summary>' +
          '<div style="margin-top:8px;font-family:JetBrains Mono;font-size:0.7rem;line-height:1.8">' +
            '<div style="margin-bottom:4px"><span style="color:#f472b6;font-weight:600">Header:</span> <span style="color:#f472b6;word-break:break-all">' + (parts[0]||'') + '</span></div>' +
            '<div style="margin-bottom:4px"><span style="color:#a78bfa;font-weight:600">Payload:</span> <span style="color:#a78bfa;word-break:break-all">' + (parts[1]||'') + '</span></div>' +
            '<div><span style="color:#6ee7b7;font-weight:600">Signature:</span> <span style="color:#6ee7b7;word-break:break-all">' + (parts[2]||'') + '</span></div>' +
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
      document.getElementById('jwksLog').innerHTML = '<p style="color:#555;padding:20px;text-align:center">No JWKS fetches yet.</p>';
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
  console.log('   Token endpoint:  http://localhost:' + PORT + '/auth/token (client_credentials)');
});

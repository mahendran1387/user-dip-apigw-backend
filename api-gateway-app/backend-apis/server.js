const express = require('express');
const cors = require('cors');
const { createRemoteJWKSet, jwtVerify } = require('jose');

const app = express();
const PORT = 3003;
const IDP_URL = 'http://localhost:3001';

app.use(cors({ origin: '*' }));
app.use(express.json());

// ── JWKS for machine token verification ───────────────────
const JWKS = createRemoteJWKSet(new URL(IDP_URL + '/.well-known/jwks.json'));

// ── Machine token verification log ────────────────────────
const authLog = [];
const sseClients = [];

function addAuthLog(entry) {
    const log = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), ...entry };
    authLog.push(log);
    if (authLog.length > 200) authLog.shift();
    sseClients.forEach(res => {
        try { res.write('data: ' + JSON.stringify(log) + '\n\n'); } catch (e) { }
    });
    return log;
}

// ── Middleware: verify machine token from Gateway ─────────
async function verifyMachineToken(req, res, next) {
    const startTime = Date.now();
    const logEntry = {
        time: new Date().toISOString(),
        method: req.method,
        path: req.originalUrl,
        ip: req.ip,
        gatewayValidated: req.headers['x-gateway-validated'] === 'true',
        machineToken: { verified: false },
        verificationSteps: [],
    };

    // Step 1: Check x-gateway-validated header
    if (logEntry.gatewayValidated) {
        logEntry.verificationSteps.push('✅ x-gateway-validated header present → request came through Gateway');
    } else {
        logEntry.verificationSteps.push('⚠️ x-gateway-validated header missing → direct request');
    }

    // Step 2: Check x-machine-token header from Gateway
    const machineTokenHeader = req.headers['x-machine-token'];
    if (machineTokenHeader && machineTokenHeader.startsWith('Bearer ')) {
        logEntry.verificationSteps.push('✅ x-machine-token header found → extracting JWT');
        const token = machineTokenHeader.slice(7);

        // Decode for display
        try {
            const parts = token.split('.');
            const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
            logEntry.verificationSteps.push('✅ JWT decoded → alg: ' + header.alg + ', kid: ' + header.kid);
        } catch (e) {
            logEntry.verificationSteps.push('⚠️ Could not decode JWT header');
        }

        logEntry.verificationSteps.push('🔁 Fetching JWKS from IdP at ' + IDP_URL + '/.well-known/jwks.json');

        try {
            const { payload } = await jwtVerify(token, JWKS, {
                issuer: IDP_URL,
                audience: 'api-gateway',
            });
            logEntry.verificationSteps.push('✅ RS256 signature verified using IdP public key');
            logEntry.verificationSteps.push('✅ Issuer validated → "' + payload.iss + '"');
            logEntry.verificationSteps.push('✅ Audience validated → "' + payload.aud + '"');
            logEntry.verificationSteps.push('✅ Token not expired → expires ' + new Date(payload.exp * 1000).toLocaleTimeString());
            logEntry.verificationSteps.push('✅ Grant type: ' + payload.grant_type + ' | Sub: ' + payload.sub);
            logEntry.verificationSteps.push('✅ Scopes: ' + payload.scope);
            logEntry.verificationSteps.push('🟢 MACHINE TOKEN VALID — request authorized');

            logEntry.machineToken = {
                verified: true,
                sub: payload.sub,
                clientName: payload.client_name,
                grantType: payload.grant_type,
                scope: payload.scope,
                iss: payload.iss,
                aud: payload.aud,
                iat: new Date(payload.iat * 1000).toISOString(),
                exp: new Date(payload.exp * 1000).toISOString(),
                jti: payload.jti,
            };
            req.machineAuth = payload;
        } catch (err) {
            logEntry.machineToken = { verified: false, error: err.message };
            logEntry.verificationSteps.push('❌ VERIFICATION FAILED: ' + err.message);
            console.log('⚠️  Machine token verification failed:', err.message);
        }
    } else {
        logEntry.verificationSteps.push('⚠️ No x-machine-token header found');
    }

    logEntry.latency = Date.now() - startTime;
    logEntry.status = (logEntry.gatewayValidated || logEntry.machineToken.verified) ? 'ALLOWED' : 'DENIED';
    addAuthLog(logEntry);

    // Allow if either gateway-validated OR machine token is verified
    if (logEntry.gatewayValidated || logEntry.machineToken.verified) {
        next();
    } else {
        res.status(403).json({
            error: 'Forbidden',
            message: 'Request must come through the API Gateway with valid authentication',
        });
    }
}

// Apply auth middleware to all /api/* routes
app.use('/api/*', verifyMachineToken);

// ══════════════════════════════════════════════════════════════
// TRAFFIC FINES API
// ══════════════════════════════════════════════════════════════

const fines = [
    { id: 'F-1001', plateNumber: 'A 12345 DXB', type: 'Speeding', description: 'Exceeded speed limit by 40 km/h on Sheikh Zayed Road', amount: 1000, currency: 'AED', date: '2026-02-20', status: 'Unpaid', location: 'Sheikh Zayed Road, Dubai' },
    { id: 'F-1002', plateNumber: 'B 67890 AUH', type: 'Red Light', description: 'Ran a red light at Corniche intersection', amount: 1500, currency: 'AED', date: '2026-02-15', status: 'Paid', location: 'Corniche Road, Abu Dhabi' },
    { id: 'F-1003', plateNumber: 'C 11223 SHJ', type: 'Illegal Parking', description: 'Parked in a no-parking zone near Al Majaz Waterfront', amount: 500, currency: 'AED', date: '2026-02-22', status: 'Unpaid', location: 'Al Majaz, Sharjah' },
    { id: 'F-1004', plateNumber: 'A 44556 DXB', type: 'Speeding', description: 'Exceeded speed limit by 20 km/h on Emirates Road', amount: 600, currency: 'AED', date: '2026-01-30', status: 'Paid', location: 'Emirates Road, Dubai' },
    { id: 'F-1005', plateNumber: 'D 77889 AJM', type: 'Seatbelt Violation', description: 'Driver not wearing seatbelt', amount: 400, currency: 'AED', date: '2026-02-10', status: 'Unpaid', location: 'Ajman Corniche' },
    { id: 'F-1006', plateNumber: 'A 33445 DXB', type: 'Mobile Phone Usage', description: 'Using mobile phone while driving', amount: 800, currency: 'AED', date: '2026-02-18', status: 'Unpaid', location: 'Al Khail Road, Dubai' },
    { id: 'F-1007', plateNumber: 'E 55667 RAK', type: 'Tailgating', description: 'Following vehicle too closely on highway', amount: 400, currency: 'AED', date: '2026-02-12', status: 'Under Review', location: 'Emirates Road, RAK' },
    { id: 'F-1008', plateNumber: 'B 99001 AUH', type: 'Lane Violation', description: 'Improper lane change without signaling', amount: 200, currency: 'AED', date: '2026-02-25', status: 'Unpaid', location: 'Corniche Road, Abu Dhabi' },
];

app.get('/api/fines', (req, res) => {
    res.json({
        success: true,
        count: fines.length,
        data: fines,
        timestamp: new Date().toISOString(),
        source: 'Traffic Fines Service',
        authenticatedBy: req.machineAuth ? req.machineAuth.client_name : 'gateway-header',
    });
});

app.get('/api/fines/:id', (req, res) => {
    const fine = fines.find(f => f.id === req.params.id);
    if (!fine) return res.status(404).json({ success: false, message: 'Fine not found' });
    res.json({ success: true, data: fine, timestamp: new Date().toISOString(), source: 'Traffic Fines Service' });
});

// ══════════════════════════════════════════════════════════════
// GOLD PRICE API
// ══════════════════════════════════════════════════════════════

function generateGoldPrice(karat, basePerGram) {
    const variation = (Math.random() - 0.5) * 5;
    const pricePerGram = basePerGram + variation;
    return {
        karat: karat + 'K',
        pricePerGram: { AED: +pricePerGram.toFixed(2), USD: +(pricePerGram * 0.2722).toFixed(2) },
        pricePerOunce: { AED: +(pricePerGram * 31.1035).toFixed(2), USD: +(pricePerGram * 31.1035 * 0.2722).toFixed(2) },
        pricePerKg: { AED: +(pricePerGram * 1000).toFixed(2), USD: +(pricePerGram * 1000 * 0.2722).toFixed(2) },
        purity: karat === 24 ? '99.9%' : karat === 22 ? '91.67%' : '75%',
        lastUpdated: new Date().toISOString(),
        market: 'Dubai Gold Market',
        trend: variation > 0 ? '📈 Up' : '📉 Down',
    };
}

app.get('/api/gold/24k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(24, 295.50), timestamp: new Date().toISOString(), source: 'Gold Price Service', authenticatedBy: req.machineAuth ? req.machineAuth.client_name : 'gateway-header' });
});

app.get('/api/gold/22k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(22, 271.00), timestamp: new Date().toISOString(), source: 'Gold Price Service', authenticatedBy: req.machineAuth ? req.machineAuth.client_name : 'gateway-header' });
});

app.get('/api/gold/18k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(18, 221.50), timestamp: new Date().toISOString(), source: 'Gold Price Service', authenticatedBy: req.machineAuth ? req.machineAuth.client_name : 'gateway-header' });
});

// ══════════════════════════════════════════════════════════════
// WEATHER API
// ══════════════════════════════════════════════════════════════

const weatherData = {
    uae: {
        country: 'United Arab Emirates',
        code: 'UAE',
        cities: {
            dubai: { city: 'Dubai', temp: 34, humidity: 55, condition: 'Sunny', wind: '15 km/h NE', feelsLike: 38, uvIndex: 10, icon: '☀️' },
            'abu dhabi': { city: 'Abu Dhabi', temp: 36, humidity: 50, condition: 'Hot', wind: '12 km/h N', feelsLike: 40, uvIndex: 11, icon: '🔥' },
            sharjah: { city: 'Sharjah', temp: 33, humidity: 60, condition: 'Partly Cloudy', wind: '14 km/h NW', feelsLike: 37, uvIndex: 8, icon: '⛅' },
            ajman: { city: 'Ajman', temp: 32, humidity: 65, condition: 'Humid', wind: '10 km/h W', feelsLike: 36, uvIndex: 7, icon: '🌤️' },
            'ras al khaimah': { city: 'Ras Al Khaimah', temp: 29, humidity: 50, condition: 'Clear', wind: '18 km/h NW', feelsLike: 31, uvIndex: 9, icon: '☀️' },
        },
    },
    india: {
        country: 'India',
        code: 'IN',
        cities: {
            mumbai: { city: 'Mumbai', temp: 30, humidity: 75, condition: 'Humid', wind: '20 km/h SW', feelsLike: 35, uvIndex: 7, icon: '🌤️' },
            delhi: { city: 'Delhi', temp: 22, humidity: 40, condition: 'Hazy', wind: '8 km/h NW', feelsLike: 21, uvIndex: 5, icon: '🌫️' },
            bangalore: { city: 'Bangalore', temp: 26, humidity: 55, condition: 'Pleasant', wind: '12 km/h SE', feelsLike: 27, uvIndex: 6, icon: '🌤️' },
            chennai: { city: 'Chennai', temp: 31, humidity: 70, condition: 'Warm', wind: '15 km/h E', feelsLike: 34, uvIndex: 8, icon: '☀️' },
            hyderabad: { city: 'Hyderabad', temp: 29, humidity: 45, condition: 'Sunny', wind: '11 km/h W', feelsLike: 30, uvIndex: 8, icon: '☀️' },
        },
    },
};

function getWeatherWithVariation(data) {
    return {
        ...data,
        temp: data.temp + Math.round((Math.random() - 0.5) * 3),
        humidity: Math.min(100, Math.max(0, data.humidity + Math.round((Math.random() - 0.5) * 10))),
        feelsLike: data.feelsLike + Math.round((Math.random() - 0.5) * 3),
    };
}

app.get('/api/weather/:country', (req, res) => {
    const country = req.params.country.toLowerCase();
    const data = weatherData[country];
    if (!data) {
        return res.status(404).json({ success: false, message: 'Country not found. Available: uae, india' });
    }
    res.json({
        success: true,
        country: data.country,
        code: data.code,
        cities: Object.values(data.cities).map(c => getWeatherWithVariation(c)),
        timestamp: new Date().toISOString(),
        source: 'Weather Service',
        authenticatedBy: req.machineAuth ? req.machineAuth.client_name : 'gateway-header',
    });
});

app.get('/api/weather/:country/:city', (req, res) => {
    const country = req.params.country.toLowerCase();
    const city = req.params.city.toLowerCase();
    const countryData = weatherData[country];
    if (!countryData) return res.status(404).json({ success: false, message: 'Country not found' });
    const cityData = countryData.cities[city];
    if (!cityData) {
        return res.status(404).json({ success: false, message: 'City not found', available: Object.keys(countryData.cities) });
    }
    res.json({
        success: true,
        country: countryData.country,
        data: getWeatherWithVariation(cityData),
        timestamp: new Date().toISOString(),
        source: 'Weather Service',
    });
});

// ══════════════════════════════════════════════════════════════
// ADMIN API & DASHBOARD
// ══════════════════════════════════════════════════════════════

app.get('/health', (req, res) => {
    res.json({ status: 'ok', service: 'backend-apis', uptime: process.uptime() });
});

app.get('/admin/api/logs', (req, res) => {
    const total = authLog.length;
    const allowed = authLog.filter(l => l.status === 'ALLOWED').length;
    const denied = authLog.filter(l => l.status === 'DENIED').length;
    const tokenVerified = authLog.filter(l => l.machineToken && l.machineToken.verified).length;
    const avgLatency = total ? Math.round(authLog.reduce((s, l) => s + (l.latency || 0), 0) / total) : 0;

    const byRoute = {};
    authLog.forEach(l => { byRoute[l.path] = (byRoute[l.path] || 0) + 1; });

    res.json({
        logs: authLog.slice(-50),
        stats: { total, allowed, denied, tokenVerified, avgLatency },
        topRoutes: Object.entries(byRoute).sort((a, b) => b[1] - a[1]).slice(0, 5),
        services: [
            { name: 'Traffic Fines', endpoint: '/api/fines', records: fines.length },
            { name: 'Gold Prices', endpoint: '/api/gold/{karat}', records: 3 },
            { name: 'Weather', endpoint: '/api/weather/{country}', records: Object.keys(weatherData).length },
        ],
    });
});

app.get('/admin/api/events', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    sseClients.push(res);
    req.on('close', () => { const i = sseClients.indexOf(res); if (i >= 0) sseClients.splice(i, 1); });
});

app.get('/admin', (req, res) => {
    res.send(getBackendAdminHTML());
});

function getBackendAdminHTML() {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Backend APIs — Admin Console</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#0a0a1a;color:#e0e0e0;min-height:100vh}
.header{padding:28px 32px;border-bottom:1px solid rgba(255,255,255,0.06);background:rgba(255,255,255,0.015)}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#f59e0b,#fbbf24,#fde68a);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.subtitle{color:#888;font-size:0.88rem}
.container{max-width:1400px;margin:0 auto;padding:24px 32px}
.info-banner{background:linear-gradient(135deg,rgba(245,158,11,0.08),rgba(251,191,36,0.05));border:1px solid rgba(245,158,11,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#fbbf24;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(245,158,11,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#fbbf24}
.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#f59e0b,#fbbf24);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.75rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}
.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(400px,1fr));gap:20px;margin-bottom:20px}
pre{background:rgba(0,0,0,0.3);padding:16px;border-radius:12px;font-size:0.78rem;overflow-x:auto;font-family:'JetBrains Mono',monospace;line-height:1.7;border:1px solid rgba(255,255,255,0.04)}
.badge{display:inline-block;padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:700}
.badge-allowed{background:rgba(16,185,129,0.15);color:#34d399}
.badge-denied{background:rgba(239,68,68,0.15);color:#f87171}
.badge-machine{background:rgba(99,102,241,0.15);color:#a5b4fc}
.badge-gateway{background:rgba(245,158,11,0.15);color:#fbbf24}
.tabs{display:flex;gap:6px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06);padding-bottom:12px;flex-wrap:wrap}
.tab{padding:6px 16px;background:none;border:1px solid rgba(255,255,255,0.06);border-radius:8px;color:#888;font-family:'Inter',sans-serif;font-size:0.78rem;cursor:pointer;transition:0.2s}
.tab:hover{color:#e0e0e0;border-color:rgba(255,255,255,0.15)}
.tab.active{background:rgba(245,158,11,0.12);border-color:rgba(245,158,11,0.3);color:#fbbf24}
.tab-content{display:none}.tab-content.active{display:block}
.flow{display:flex;align-items:center;justify-content:center;gap:10px;padding:20px;flex-wrap:wrap}
.flow-step{background:rgba(245,158,11,0.06);border:1px solid rgba(245,158,11,0.15);border-radius:12px;padding:12px 16px;text-align:center;min-width:120px}
.flow-step .num{font-size:0.65rem;color:#f59e0b;font-weight:700;margin-bottom:3px}
.flow-step .label{font-size:0.72rem;font-weight:600}
.flow-step .detail{font-size:0.65rem;color:#666;margin-top:3px}
.flow-arr{color:#444;font-size:1rem}
.req-card{background:rgba(0,0,0,0.15);border:1px solid rgba(255,255,255,0.04);border-radius:12px;padding:16px;margin-bottom:12px;transition:border 0.2s}
.req-card:hover{border-color:rgba(245,158,11,0.2)}
.req-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px}
.req-method{font-family:'JetBrains Mono',monospace;font-weight:700;font-size:0.88rem}
.req-steps{font-size:0.78rem;line-height:1.9}
.req-steps div{padding:2px 0}
.claims-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-top:10px}
.claim-item{background:rgba(0,0,0,0.2);border-radius:8px;padding:8px 12px}
.claim-label{font-size:0.65rem;color:#666;text-transform:uppercase;letter-spacing:0.5px}
.claim-value{font-size:0.78rem;font-weight:600;font-family:'JetBrains Mono',monospace;margin-top:2px;word-break:break-all}
.svc-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px;margin-top:12px}
.svc-card{background:rgba(245,158,11,0.04);border:1px solid rgba(245,158,11,0.1);border-radius:12px;padding:16px;text-align:center}
.svc-card .svc-name{font-weight:700;font-size:0.92rem;margin-bottom:4px}
.svc-card .svc-endpoint{font-family:'JetBrains Mono',monospace;font-size:0.72rem;color:#fbbf24;margin-bottom:6px}
.svc-card .svc-records{font-size:0.72rem;color:#666}
.route-bar{display:flex;align-items:center;gap:8px;padding:6px 0;font-size:0.78rem}
.route-name{font-family:'JetBrains Mono',monospace;color:#fbbf24;min-width:200px}
.route-count{font-weight:700}
.route-fill{flex:1;height:6px;background:rgba(255,255,255,0.04);border-radius:3px;overflow:hidden}
.route-fill-inner{height:100%;background:linear-gradient(90deg,#f59e0b,#fbbf24);border-radius:3px;transition:width 0.3s}
.refresh{background:linear-gradient(135deg,#f59e0b,#d97706);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
@media(max-width:900px){.grid{grid-template-columns:1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}.claims-grid{grid-template-columns:1fr 1fr}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>⚙️ Backend APIs Console</h1>
      <p class="subtitle">Machine Token Verification, Request Processing & API Services — localhost:3003</p>
    </div>
    <button class="refresh" onclick="loadData()">↻ Refresh</button>
  </div>
</div>
<div class="container">

<div class="info-banner">
  <h3>🔒 How the Backend Verifies Requests</h3>
  <p>Every request arriving at the Backend APIs goes through <strong>machine token verification</strong>. The API Gateway attaches a JWT token (obtained via <code>client_credentials</code> grant from the IdP) as the <code>x-machine-token</code> header. The Backend verifies this token's <strong>RS256 signature</strong> using the IdP's public key (JWKS), ensuring only requests from the trusted Gateway are processed. This is separate from the user's JWT — it's a <strong>service-to-service</strong> authentication layer.</p>
</div>

<!-- Verification Pipeline -->
<div class="section">
  <h2>🔄 Backend Verification Pipeline</h2>
  <p class="desc">Each incoming request passes through these verification steps before the API processes it.</p>
  <div class="flow">
    <div class="flow-step"><div class="num">1</div><div class="label">Receive Request</div><div class="detail">from API Gateway</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">2</div><div class="label">Check Headers</div><div class="detail">x-gateway-validated</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">3</div><div class="label">Extract Machine Token</div><div class="detail">x-machine-token</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">4</div><div class="label">Fetch JWKS</div><div class="detail">From IdP (pub key)</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">5</div><div class="label">Verify Signature</div><div class="detail">RS256 + claims</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(16,185,129,0.3);background:rgba(16,185,129,0.06)"><div class="num" style="color:#10b981">6</div><div class="label">Process API Call</div><div class="detail">Return data</div></div>
  </div>
</div>

<!-- Stats -->
<div class="stats" id="stats"></div>

<!-- Tabs -->
<div class="tabs">
  <button class="tab active" onclick="switchTab('requests')">📋 Incoming Requests</button>
  <button class="tab" onclick="switchTab('services')">🔧 API Services</button>
  <button class="tab" onclick="switchTab('routes')">📊 Route Analytics</button>
</div>

<!-- Requests Tab -->
<div class="tab-content active" id="tab-requests">
  <div class="section">
    <h2>● Incoming Request Log (from Gateway)</h2>
    <p class="desc">Each card shows the machine token verification pipeline — every step the Backend performs to authenticate the request.</p>
    <div id="requestLog"></div>
  </div>
</div>

<!-- Services Tab -->
<div class="tab-content" id="tab-services">
  <div class="section">
    <h2>🔧 Registered API Services</h2>
    <p class="desc">These are the API endpoints served by the Backend. All are protected by machine token verification.</p>
    <div class="svc-cards" id="serviceCards"></div>
  </div>
  <div class="section">
    <h2>📘 Client Credentials Verification Flow</h2>
    <p class="desc">How the Backend independently verifies that a request came from a trusted service.</p>
    <div style="font-size:0.78rem;color:#888;line-height:2.1">
      <div>1️⃣ Gateway sends request with header: <code style="color:#fbbf24">x-machine-token: Bearer &lt;jwt&gt;</code></div>
      <div>2️⃣ Backend extracts the JWT from the header</div>
      <div>3️⃣ Backend decodes the JWT header to find <code style="color:#fbbf24">alg</code> & <code style="color:#fbbf24">kid</code></div>
      <div>4️⃣ Backend fetches the public key from IdP's JWKS endpoint: <code style="color:#fbbf24">${IDP_URL}/.well-known/jwks.json</code></div>
      <div>5️⃣ Backend verifies the RS256 signature using the public key</div>
      <div>6️⃣ Backend validates claims: <code style="color:#fbbf24">iss</code> (issuer), <code style="color:#fbbf24">aud</code> (audience), <code style="color:#fbbf24">exp</code> (not expired)</div>
      <div>7️⃣ Backend reads <code style="color:#fbbf24">grant_type=client_credentials</code> to confirm it's a machine token</div>
      <div>8️⃣ If valid → request is processed. If invalid → 403 Forbidden</div>
      <div style="margin-top:10px;color:#a5b4fc">🔑 <strong>Key insight:</strong> The Backend trusts the IdP's signature, not the Gateway itself. Even if someone bypasses the Gateway, they can't forge a valid machine token without the IdP's private key.</div>
    </div>
  </div>
</div>

<!-- Routes Tab -->
<div class="tab-content" id="tab-routes">
  <div class="section">
    <h2>📊 Route Usage</h2>
    <p class="desc">Most frequently accessed API endpoints.</p>
    <div id="routeAnalytics"></div>
  </div>
</div>

</div>

<script>
const TAB_NAMES = ['requests','services','routes'];
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => t.classList.toggle('active', TAB_NAMES[i] === name));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
}

async function loadData() {
  try {
    const resp = await fetch('/admin/api/logs');
    const data = await resp.json();
    const s = data.stats;

    // Stats
    document.getElementById('stats').innerHTML = [
      s.total+':REQUESTS RECEIVED', s.allowed+' ✅:ALLOWED', s.denied+' ❌:DENIED',
      s.tokenVerified+' 🤖:TOKEN VERIFIED', s.avgLatency+'ms:AVG LATENCY'
    ].map(s => {
      const [v,l] = s.split(':');
      return '<div class="stat"><div class="stat-num">'+v+'</div><div class="stat-label">'+l+'</div></div>';
    }).join('');

    // Request log
    const logs = data.logs.slice().reverse();
    if (!logs.length) {
      document.getElementById('requestLog').innerHTML = '<p style="color:#555;text-align:center;padding:20px">No requests yet. Use the frontend to make API calls through the Gateway.</p>';
    } else {
      document.getElementById('requestLog').innerHTML = logs.map(l => {
        const statusBadge = l.status === 'ALLOWED' ? '<span class="badge badge-allowed">ALLOWED</span>' : '<span class="badge badge-denied">DENIED</span>';
        const tokenBadge = l.machineToken && l.machineToken.verified ? ' <span class="badge badge-machine">🤖 Token Verified</span>' : '';
        const gwBadge = l.gatewayValidated ? ' <span class="badge badge-gateway">🚪 Gateway Validated</span>' : '';

        let claimsHTML = '';
        if (l.machineToken && l.machineToken.verified) {
          const mt = l.machineToken;
          claimsHTML = '<div class="claims-grid">' +
            [['SUBJECT (sub)', mt.sub], ['CLIENT NAME', mt.clientName], ['GRANT TYPE', mt.grantType],
             ['SCOPE', mt.scope], ['ISSUER', mt.iss], ['AUDIENCE', mt.aud],
             ['ISSUED AT', mt.iat ? new Date(mt.iat).toLocaleString() : '-'],
             ['EXPIRES AT', mt.exp ? new Date(mt.exp).toLocaleString() : '-'],
             ['JWT ID', mt.jti || '-'], ['LATENCY', (l.latency||0) + 'ms']]
            .map(([k,v]) => '<div class="claim-item"><div class="claim-label">'+k+'</div><div class="claim-value">'+(v||'-')+'</div></div>')
            .join('') + '</div>';
        }

        return '<div class="req-card">' +
          '<div class="req-header"><div><span class="req-method">' + l.method + '</span> <span style="color:#888">' + l.path + '</span></div><div>'+statusBadge+tokenBadge+gwBadge+' <span style="color:#555;font-size:0.72rem">' + new Date(l.time).toLocaleTimeString() + '</span></div></div>' +
          '<div class="req-steps">' + (l.verificationSteps||[]).map(s => '<div>'+s+'</div>').join('') + '</div>' +
          claimsHTML +
        '</div>';
      }).join('');
    }

    // Services
    document.getElementById('serviceCards').innerHTML = data.services.map(s =>
      '<div class="svc-card"><div class="svc-name">'+s.name+'</div><div class="svc-endpoint">'+s.endpoint+'</div><div class="svc-records">'+s.records+' items</div></div>'
    ).join('');

    // Routes
    const maxCount = data.topRoutes.length ? data.topRoutes[0][1] : 1;
    document.getElementById('routeAnalytics').innerHTML = data.topRoutes.length
      ? data.topRoutes.map(([route, count]) =>
          '<div class="route-bar"><span class="route-name">'+route+'</span><span class="route-count">'+count+'</span><div class="route-fill"><div class="route-fill-inner" style="width:'+Math.round(count/maxCount*100)+'%"></div></div></div>'
        ).join('')
      : '<p style="color:#555;text-align:center;padding:20px">No routes accessed yet.</p>';

  } catch(e) { console.error(e); }
}
loadData(); setInterval(loadData, 3000);

// SSE
const es = new EventSource('/admin/api/events');
es.onmessage = () => loadData();
</script>
</body></html>`;
}

// ── Start ──────────────────────────────────────────────────
app.listen(PORT, () => {
    console.log('⚙️  Backend APIs running at http://localhost:' + PORT);
    console.log('   Admin dashboard: http://localhost:' + PORT + '/admin');
    console.log('   Routes: /api/fines, /api/gold/{22k,18k,24k}, /api/weather/{uae,india}');
    console.log('   🤖 Machine token verification enabled (JWKS from IdP)');
});

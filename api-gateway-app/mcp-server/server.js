const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = 3004;
const IDP_URL = 'http://localhost:3001';
const GATEWAY_URL = 'http://localhost:3002';

app.use(cors({ origin: '*' }));
app.use(express.json());

// ══════════════════════════════════════════════════════════════
// STATE
// ══════════════════════════════════════════════════════════════
let discoveredTools = [];
let agentToken = null;
let agentTokenExpiry = 0;
const chatHistory = [];
const flowLogs = [];
const sseClients = [];

function addFlowLog(entry) {
    const log = { id: crypto.randomUUID(), timestamp: new Date().toISOString(), ...entry };
    flowLogs.push(log);
    if (flowLogs.length > 200) flowLogs.shift();
    sseClients.forEach(res => {
        try { res.write('data: ' + JSON.stringify(log) + '\n\n'); } catch (e) { }
    });
    return log;
}

// ══════════════════════════════════════════════════════════════
// AI AGENT CLIENT CREDENTIALS (MCP Server's own identity)
// ══════════════════════════════════════════════════════════════
async function acquireAgentToken() {
    try {
        const resp = await fetch(IDP_URL + '/auth/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                grant_type: 'client_credentials',
                client_id: 'ai-agent-service',
                client_secret: 'ai-secret-2026!',
                scope: 'api:read api:write',
            }),
        });
        if (!resp.ok) { console.error('❌ Agent token failed:', await resp.text()); return; }
        const data = await resp.json();
        agentToken = data.access_token;
        const claims = JSON.parse(Buffer.from(agentToken.split('.')[1], 'base64url').toString());
        agentTokenExpiry = claims.exp * 1000;
        console.log('🤖 Agent machine token acquired (expires: ' + new Date(agentTokenExpiry).toLocaleTimeString() + ')');
        const refreshIn = (data.expires_in - 120) * 1000;
        if (refreshIn > 0) setTimeout(acquireAgentToken, refreshIn);
    } catch (e) {
        console.error('❌ Agent token error:', e.message);
        setTimeout(acquireAgentToken, 5000);
    }
}

// ══════════════════════════════════════════════════════════════
// API DISCOVERY — Fetch available tools from Gateway
// ══════════════════════════════════════════════════════════════
async function discoverAPIs() {
    try {
        const resp = await fetch(GATEWAY_URL + '/api/discovery');
        if (!resp.ok) throw new Error('Discovery endpoint returned ' + resp.status);
        const discovery = await resp.json();

        discoveredTools = discovery.endpoints.map(ep => ({
            name: ep.id,
            description: ep.description,
            method: ep.method,
            path: ep.path,
            parameters: ep.parameters,
            tags: ep.tags,
            inputSchema: {
                type: 'object',
                properties: {},
                required: [],
            },
        }));

        console.log('📡 Discovered ' + discoveredTools.length + ' API tools from Gateway:');
        discoveredTools.forEach(t => console.log('   → ' + t.name + ': ' + t.description));
        return discoveredTools;
    } catch (e) {
        console.error('❌ API Discovery failed:', e.message);
        setTimeout(discoverAPIs, 5000);
        return [];
    }
}

// ══════════════════════════════════════════════════════════════
// TOKEN EXCHANGE — Exchange caller's JWT for delegated token
// ══════════════════════════════════════════════════════════════
async function exchangeToken(callerToken) {
    const startTime = Date.now();
    try {
        const resp = await fetch(IDP_URL + '/auth/token-exchange', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
                subject_token: callerToken,
                subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
                client_id: 'ai-agent-service',
                client_secret: 'ai-secret-2026!',
                scope: 'api:read api:write',
            }),
        });

        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.message || 'Token exchange failed');
        }

        const data = await resp.json();
        const claims = JSON.parse(Buffer.from(data.access_token.split('.')[1], 'base64url').toString());

        addFlowLog({
            step: 'TOKEN_EXCHANGE',
            status: 'success',
            latency: Date.now() - startTime,
            original_subject: data.original_subject,
            original_subject_type: data.original_subject_type,
            delegated_to: 'ai-agent-service',
            scopes: data.scope,
            claims_preview: {
                sub: claims.sub,
                act: claims.act,
                original_username: claims.original_username,
                grant_type: claims.grant_type,
            },
        });

        return { token: data.access_token, claims, metadata: data };
    } catch (e) {
        addFlowLog({
            step: 'TOKEN_EXCHANGE',
            status: 'error',
            latency: Date.now() - startTime,
            error: e.message,
        });
        throw e;
    }
}

// ══════════════════════════════════════════════════════════════
// CALL GATEWAY API — Execute a tool call via the Gateway
// ══════════════════════════════════════════════════════════════
async function callGatewayAPI(method, path, delegatedToken) {
    const startTime = Date.now();
    try {
        const resp = await fetch(GATEWAY_URL + path, {
            method,
            headers: {
                'Authorization': 'Bearer ' + delegatedToken,
                'Content-Type': 'application/json',
                'x-flow-type': 'ai-agent',
                'x-agent-id': 'ai-agent-service',
            },
        });

        const data = await resp.json();
        const latency = Date.now() - startTime;

        addFlowLog({
            step: 'GATEWAY_CALL',
            status: resp.ok ? 'success' : 'error',
            method, path, httpStatus: resp.status, latency,
            gatewayValidated: resp.headers.get('x-gateway-validated'),
        });

        return { ok: resp.ok, status: resp.status, data, latency };
    } catch (e) {
        addFlowLog({
            step: 'GATEWAY_CALL',
            status: 'error',
            method, path, error: e.message,
            latency: Date.now() - startTime,
        });
        throw e;
    }
}

// ══════════════════════════════════════════════════════════════
// INTENT PARSING — Map natural language to API tools
// ══════════════════════════════════════════════════════════════
function parseIntent(message) {
    const lower = message.toLowerCase();

    // Fines
    if (lower.includes('fine') || lower.includes('traffic') || lower.includes('violation') || lower.includes('penalty')) {
        return { tool: 'get_fines', path: '/api/fines', method: 'GET', confidence: 0.95 };
    }

    // Gold prices
    if (lower.includes('gold')) {
        if (lower.includes('24') || lower.includes('pure')) {
            return { tool: 'get_gold_24k', path: '/api/gold/24k', method: 'GET', confidence: 0.95 };
        }
        if (lower.includes('22')) {
            return { tool: 'get_gold_22k', path: '/api/gold/22k', method: 'GET', confidence: 0.95 };
        }
        if (lower.includes('18')) {
            return { tool: 'get_gold_18k', path: '/api/gold/18k', method: 'GET', confidence: 0.95 };
        }
        if (lower.includes('all') || lower.includes('every') || lower.includes('compare')) {
            return { tool: 'get_gold_all', path: '/api/gold/24k', method: 'GET', confidence: 0.85, fetchAll: true };
        }
        return { tool: 'get_gold_24k', path: '/api/gold/24k', method: 'GET', confidence: 0.80 };
    }

    // Weather
    if (lower.includes('weather') || lower.includes('temperature') || lower.includes('climate')) {
        if (lower.includes('india') || lower.includes('mumbai') || lower.includes('delhi') || lower.includes('bangalore')) {
            return { tool: 'get_weather_india', path: '/api/weather/india', method: 'GET', confidence: 0.95 };
        }
        if (lower.includes('uae') || lower.includes('dubai') || lower.includes('abu dhabi') || lower.includes('sharjah')) {
            return { tool: 'get_weather_uae', path: '/api/weather/uae', method: 'GET', confidence: 0.95 };
        }
        return { tool: 'get_weather_uae', path: '/api/weather/uae', method: 'GET', confidence: 0.70 };
    }

    // Help / list tools
    if (lower.includes('help') || lower.includes('what can') || lower.includes('list') || lower.includes('available') || lower.includes('tool')) {
        return { tool: 'help', confidence: 1.0 };
    }

    return null;
}

function formatResponse(tool, data) {
    if (tool === 'get_fines' && data.data) {
        const fines = data.data;
        return `Found **${fines.length} traffic fines**:\n\n` +
            fines.map((f, i) => `${i + 1}. **${f.type}** — ${f.description}\n   💰 ${f.amount} ${f.currency} | 📍 ${f.location} | 📅 ${f.date} | Status: ${f.status}`).join('\n\n');
    }

    if (tool.startsWith('get_gold') && data.data) {
        const g = data.data;
        return `**${g.karat} Gold Price** (${g.market})\n\n` +
            `💰 Per Gram: **${g.pricePerGram.AED} AED** (${g.pricePerGram.USD} USD)\n` +
            `📊 Per Ounce: ${g.pricePerOunce.AED} AED\n` +
            `📊 Per Kg: ${g.pricePerKg.AED} AED\n` +
            `📈 Trend: ${g.trend} | Purity: ${g.purity}`;
    }

    if (tool.startsWith('get_weather') && data.data) {
        const cities = data.data;
        return `**Weather for ${data.country}** (${cities.length} cities):\n\n` +
            cities.map(c => `${c.icon} **${c.city}**: ${c.temp}°C — ${c.condition}\n   💧 Humidity: ${c.humidity}% | 💨 Wind: ${c.wind} | UV: ${c.uvIndex}`).join('\n\n');
    }

    return JSON.stringify(data, null, 2);
}

// ══════════════════════════════════════════════════════════════
// MCP PROTOCOL ENDPOINTS (HTTP/SSE Transport)
// ══════════════════════════════════════════════════════════════

// MCP: List available tools
app.get('/mcp/tools', (req, res) => {
    res.json({
        tools: discoveredTools.map(t => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
        })),
    });
});

// MCP: Call a tool
app.post('/mcp/tools/call', async (req, res) => {
    const { name, arguments: args, caller_token } = req.body;

    const tool = discoveredTools.find(t => t.name === name);
    if (!tool) {
        return res.status(404).json({ error: 'Tool not found', available: discoveredTools.map(t => t.name) });
    }

    if (!caller_token) {
        return res.status(401).json({ error: 'caller_token required for token exchange' });
    }

    try {
        // Step 1: Token Exchange
        const exchangeResult = await exchangeToken(caller_token);

        // Step 2: Call Gateway with delegated token
        const apiResult = await callGatewayAPI(tool.method, tool.path, exchangeResult.token);

        res.json({
            content: [{ type: 'text', text: JSON.stringify(apiResult.data) }],
            isError: !apiResult.ok,
            _meta: {
                tool: name,
                flow: 'token-exchange → gateway → backend',
                latency: apiResult.latency,
                delegated_token_claims: {
                    sub: exchangeResult.claims.sub,
                    act: exchangeResult.claims.act,
                    original_username: exchangeResult.claims.original_username,
                },
            },
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// MCP: Server info
app.get('/mcp/info', (req, res) => {
    res.json({
        name: 'AI Agent MCP Server',
        version: '1.0.0',
        transport: 'HTTP/SSE',
        port: PORT,
        capabilities: {
            tools: true,
            resources: false,
            prompts: false,
        },
        discovered_tools: discoveredTools.length,
        agent_token_status: agentToken ? 'active' : 'pending',
        agent_token_expires: agentTokenExpiry ? new Date(agentTokenExpiry).toISOString() : null,
        gateway_url: GATEWAY_URL,
        idp_url: IDP_URL,
    });
});

// ══════════════════════════════════════════════════════════════
// CHAT ENDPOINT — Frontend AI Agent Chat Interface
// ══════════════════════════════════════════════════════════════
app.post('/agent/chat', async (req, res) => {
    const { message, caller_token } = req.body;
    const startTime = Date.now();
    const steps = [];

    if (!message) {
        return res.status(400).json({ error: 'message is required' });
    }

    // Track this chat
    const chatEntry = {
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        userMessage: message,
        steps: [],
        response: null,
    };

    try {
        // Step 1: Parse intent
        steps.push({ step: 1, name: 'Intent Parsing', status: 'processing', detail: 'Analyzing: "' + message + '"' });
        const intent = parseIntent(message);

        if (!intent) {
            const responseText = "I couldn't understand that request. Try asking about:\n\n" +
                "🚗 **Traffic Fines** — \"Show me my fines\"\n" +
                "💰 **Gold Prices** — \"What's the 24k gold price?\"\n" +
                "🌤️ **Weather** — \"Weather in Dubai\" or \"Weather in India\"";
            chatEntry.response = responseText;
            chatEntry.steps = [{ step: 1, name: 'Intent Parsing', status: 'no_match', detail: 'Could not match intent' }];
            chatHistory.push(chatEntry);
            return res.json({ response: responseText, steps: chatEntry.steps, intent: null });
        }

        if (intent.tool === 'help') {
            const helpText = "Here are the APIs I can access through the Gateway:\n\n" +
                discoveredTools.map(t => `• **${t.name}** — ${t.description}`).join('\n') +
                "\n\nJust ask in natural language! For example:\n" +
                "- \"Show me my traffic fines\"\n" +
                "- \"What's the gold price for 24k?\"\n" +
                "- \"Weather in India\"";
            chatEntry.response = helpText;
            chatEntry.steps = [{ step: 1, name: 'Intent Parsing', status: 'help', detail: 'User asked for help' }];
            chatHistory.push(chatEntry);
            return res.json({ response: helpText, steps: chatEntry.steps, intent: { tool: 'help' } });
        }

        steps[0].status = 'done';
        steps[0].detail = `Matched tool: ${intent.tool} (confidence: ${Math.round(intent.confidence * 100)}%)`;

        addFlowLog({ step: 'INTENT_PARSE', tool: intent.tool, confidence: intent.confidence, message });

        // Step 2: Token Exchange (if caller_token provided)
        let delegatedToken = null;
        if (caller_token) {
            steps.push({ step: 2, name: 'Token Exchange (RFC 8693)', status: 'processing', detail: 'Exchanging caller JWT for delegated token...' });
            const exchangeResult = await exchangeToken(caller_token);
            delegatedToken = exchangeResult.token;
            steps[1].status = 'done';
            steps[1].detail = `Delegated token issued — act: {sub: "${exchangeResult.claims.act?.sub}"}, agent: "${exchangeResult.claims.sub}"`;
            steps[1].claims = {
                sub: exchangeResult.claims.sub,
                act: exchangeResult.claims.act,
                original_username: exchangeResult.claims.original_username,
                original_roles: exchangeResult.claims.original_roles,
                scope: exchangeResult.claims.scope,
            };
        } else {
            steps.push({ step: 2, name: 'Token Exchange', status: 'skipped', detail: 'No caller token — using agent machine token' });
            delegatedToken = agentToken;
        }

        // Step 3: Call Gateway API
        steps.push({ step: 3, name: 'Gateway API Call', status: 'processing', detail: `${intent.method} ${intent.path} via Gateway` });

        let apiResult;
        if (intent.fetchAll) {
            // Fetch all gold prices
            const [r24, r22, r18] = await Promise.all([
                callGatewayAPI('GET', '/api/gold/24k', delegatedToken),
                callGatewayAPI('GET', '/api/gold/22k', delegatedToken),
                callGatewayAPI('GET', '/api/gold/18k', delegatedToken),
            ]);
            const combined = [r24.data, r22.data, r18.data].map(d => formatResponse('get_gold_24k', d)).join('\n\n---\n\n');
            steps[2].status = 'done';
            steps[2].detail = `Fetched 3 gold prices (24k, 22k, 18k) — ${r24.latency}ms avg`;

            chatEntry.response = combined;
            chatEntry.steps = steps;
            chatHistory.push(chatEntry);
            return res.json({ response: combined, steps, intent, totalLatency: Date.now() - startTime });
        }

        apiResult = await callGatewayAPI(intent.method, intent.path, delegatedToken);

        if (!apiResult.ok) {
            steps[2].status = 'error';
            steps[2].detail = `Gateway returned ${apiResult.status}: ${JSON.stringify(apiResult.data)}`;
            chatEntry.steps = steps;
            chatEntry.response = `Error: Gateway returned ${apiResult.status}`;
            chatHistory.push(chatEntry);
            return res.json({ response: chatEntry.response, steps, intent, error: true });
        }

        steps[2].status = 'done';
        steps[2].detail = `200 OK — ${apiResult.latency}ms`;

        // Step 4: Format response
        steps.push({ step: 4, name: 'Response Formatting', status: 'done', detail: 'Formatting API data for natural language display' });

        const responseText = formatResponse(intent.tool, apiResult.data);
        chatEntry.response = responseText;
        chatEntry.steps = steps;
        chatHistory.push(chatEntry);

        res.json({
            response: responseText,
            steps,
            intent,
            totalLatency: Date.now() - startTime,
            tokenExchange: caller_token ? true : false,
        });

    } catch (e) {
        chatEntry.response = '❌ Error: ' + e.message;
        chatEntry.steps = steps;
        chatHistory.push(chatEntry);
        res.status(500).json({ response: '❌ Error: ' + e.message, steps, error: true });
    }
});

// ══════════════════════════════════════════════════════════════
// ADMIN API & DASHBOARD
// ══════════════════════════════════════════════════════════════

app.get('/admin/api/status', (req, res) => {
    res.json({
        server: { port: PORT, uptime: process.uptime() },
        agent: {
            tokenStatus: agentToken ? 'active' : 'pending',
            tokenExpires: agentTokenExpiry ? new Date(agentTokenExpiry).toISOString() : null,
        },
        discovery: { tools: discoveredTools.length, toolNames: discoveredTools.map(t => t.name) },
        chat: { totalMessages: chatHistory.length, recentMessages: chatHistory.slice(-20) },
        flowLogs: flowLogs.slice(-50),
    });
});

app.get('/admin/api/events', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'Connection': 'keep-alive' });
    sseClients.push(res);
    req.on('close', () => { const i = sseClients.indexOf(res); if (i >= 0) sseClients.splice(i, 1); });
});

app.get('/admin', (req, res) => { res.send(getMCPAdminHTML()); });

function getMCPAdminHTML() {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MCP Server — Admin Console</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Inter',sans-serif;background:#06061a;color:#e0e0e0;min-height:100vh}
.header{padding:28px 32px;border-bottom:1px solid rgba(255,255,255,0.06);background:rgba(255,255,255,0.015)}
h1{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#f59e0b,#f97316,#ef4444);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}
.subtitle{color:#888;font-size:0.88rem}
.container{max-width:1400px;margin:0 auto;padding:24px 32px}
.info-banner{background:linear-gradient(135deg,rgba(245,158,11,0.08),rgba(249,115,22,0.05));border:1px solid rgba(245,158,11,0.15);border-radius:14px;padding:20px 24px;margin-bottom:24px}
.info-banner h3{font-size:0.92rem;font-weight:700;color:#fbbf24;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.info-banner p{font-size:0.82rem;color:#8888aa;line-height:1.7}
.info-banner code{background:rgba(245,158,11,0.15);padding:1px 6px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#fbbf24}
.stats{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.06);border-radius:14px;padding:18px 24px;min-width:130px}
.stat-num{font-size:1.8rem;font-weight:800;background:linear-gradient(135deg,#f59e0b,#f97316);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-label{color:#666;font-size:0.75rem;margin-top:2px;text-transform:uppercase;letter-spacing:0.5px}
.section{background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.06);border-radius:16px;padding:24px;margin-bottom:20px}
.section h2{font-size:1rem;font-weight:700;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.section .desc{font-size:0.78rem;color:#666;margin-bottom:16px;line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:20px}
.flow{display:flex;align-items:center;justify-content:center;gap:8px;padding:16px;flex-wrap:wrap}
.flow-step{background:rgba(245,158,11,0.06);border:1px solid rgba(245,158,11,0.15);border-radius:12px;padding:12px 16px;text-align:center;min-width:120px}
.flow-step .num{font-size:0.68rem;color:#f59e0b;font-weight:700;margin-bottom:4px}
.flow-step .label{font-size:0.76rem;font-weight:600}
.flow-step .detail{font-size:0.66rem;color:#666;margin-top:4px}
.flow-arr{color:#444;font-size:1rem}
.tool-card{background:rgba(0,0,0,0.15);border:1px solid rgba(255,255,255,0.04);border-radius:12px;padding:16px;margin-bottom:10px}
.tool-card h4{color:#fbbf24;font-size:0.85rem;margin-bottom:6px;display:flex;align-items:center;gap:6px}
.tool-card .tool-desc{font-size:0.78rem;color:#888;margin-bottom:8px}
.tool-card .tool-meta{display:flex;gap:8px;font-size:0.72rem}
.badge{padding:3px 10px;border-radius:8px;font-size:0.72rem;font-weight:600;display:inline-block;margin:1px 2px}
.badge-tool{background:rgba(245,158,11,0.12);color:#fbbf24}
.badge-method{background:rgba(16,185,129,0.12);color:#34d399}
.log-entry{font-size:0.78rem;padding:8px 12px;border-bottom:1px solid rgba(255,255,255,0.03);display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.log-time{color:#666;font-family:'JetBrains Mono',monospace;font-size:0.72rem;min-width:80px}
.log-badge{padding:2px 8px;border-radius:6px;font-size:0.68rem;font-weight:600}
.log-badge.success{background:rgba(16,185,129,0.12);color:#34d399}
.log-badge.error{background:rgba(239,68,68,0.12);color:#f87171}
.log-badge.info{background:rgba(99,102,241,0.12);color:#818cf8}
pre{background:rgba(0,0,0,0.3);padding:16px;border-radius:12px;font-size:0.78rem;overflow-x:auto;font-family:'JetBrains Mono',monospace;line-height:1.7;border:1px solid rgba(255,255,255,0.04)}
.refresh{background:linear-gradient(135deg,#f59e0b,#f97316);border:none;color:white;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:0.82rem;font-weight:600;font-family:'Inter',sans-serif}
.refresh:hover{opacity:0.9}
.header-row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.tabs{display:flex;gap:6px;margin-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06);padding-bottom:12px;flex-wrap:wrap}
.tab{padding:6px 16px;background:none;border:1px solid rgba(255,255,255,0.06);border-radius:8px;color:#888;font-family:'Inter',sans-serif;font-size:0.78rem;cursor:pointer;transition:0.2s}
.tab:hover{color:#e0e0e0;border-color:rgba(255,255,255,0.15)}
.tab.active{background:rgba(245,158,11,0.12);border-color:rgba(245,158,11,0.3);color:#fbbf24}
.tab-content{display:none}.tab-content.active{display:block}
@media(max-width:900px){.grid{grid-template-columns:1fr}.flow{flex-direction:column}.flow-arr{transform:rotate(90deg)}}
</style>
</head>
<body>
<div class="header">
  <div class="header-row">
    <div>
      <h1>🤖 MCP Server Console</h1>
      <p class="subtitle">AI Agent — Model Context Protocol Server • API Discovery • Token Exchange (RFC 8693)</p>
    </div>
    <button class="refresh" onclick="loadData()">↻ Refresh</button>
  </div>
</div>
<div class="container">

<div class="info-banner">
  <h3>📘 What is an MCP Server?</h3>
  <p>The <strong>Model Context Protocol (MCP) Server</strong> acts as a bridge between AI Agents and your APIs. It <strong>discovers</strong> available APIs from the Gateway, exposes them as <strong>MCP tools</strong>, and handles <strong>Token Exchange (RFC 8693)</strong> to securely delegate access. The AI Agent never accesses APIs directly — every call flows through: <code>AI Agent → MCP Server → Token Exchange → API Gateway → Backend</code>.</p>
</div>

<div class="section">
  <h2>🔄 AI Agent Request Flow</h2>
  <p class="desc">Every AI Agent request follows this 7-step security pipeline:</p>
  <div class="flow">
    <div class="flow-step"><div class="num">STEP 1</div><div class="label">User → AI Agent</div><div class="detail">Natural language<br>query + user JWT</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 2</div><div class="label">Intent Parsing</div><div class="detail">Map query to<br>MCP tool</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step" style="border-color:rgba(239,68,68,0.3);background:rgba(239,68,68,0.04)"><div class="num" style="color:#ef4444">STEP 3</div><div class="label">Token Exchange</div><div class="detail">RFC 8693<br>Delegated JWT</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 4</div><div class="label">Gateway Call</div><div class="detail">Bearer delegated<br>token</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 5</div><div class="label">Gateway Validates</div><div class="detail">JWT + JWKS<br>verify</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 6</div><div class="label">Backend Processes</div><div class="detail">Machine token<br>verified</div></div>
    <div class="flow-arr">→</div>
    <div class="flow-step"><div class="num">STEP 7</div><div class="label">Response → Agent</div><div class="detail">Formatted for<br>user</div></div>
  </div>
</div>

<div class="stats" id="stats"></div>

<div class="tabs">
  <button class="tab active" onclick="switchTab('tools')">🔧 Discovered Tools</button>
  <button class="tab" onclick="switchTab('flowlogs')">📋 Flow Logs</button>
  <button class="tab" onclick="switchTab('chat')">💬 Chat History</button>
</div>

<div class="tab-content active" id="tab-tools">
  <div class="section">
    <h2>🔧 Discovered MCP Tools</h2>
    <p class="desc">These tools were auto-discovered from the API Gateway's <code>/api/discovery</code> endpoint at startup. Each tool maps to a specific backend API.</p>
    <div id="toolsList"></div>
  </div>
</div>

<div class="tab-content" id="tab-flowlogs">
  <div class="section">
    <h2>📋 Flow Execution Logs</h2>
    <p class="desc">Real-time log of every step in the AI Agent request pipeline — intent parsing, token exchange, gateway calls.</p>
    <div id="flowLogsList"></div>
  </div>
</div>

<div class="tab-content" id="tab-chat">
  <div class="section">
    <h2>💬 Chat History</h2>
    <p class="desc">All natural language queries processed by the AI Agent.</p>
    <div id="chatList"></div>
  </div>
</div>

</div>

<script>
const TAB_NAMES = ['tools','flowlogs','chat'];
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => t.classList.toggle('active', TAB_NAMES[i] === name));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
}

async function loadData() {
  try {
    const r = await fetch('/admin/api/status');
    const d = await r.json();

    document.getElementById('stats').innerHTML = [
      'Discovered Tools:'+d.discovery.tools,
      'Chat Messages:'+d.chat.totalMessages,
      'Flow Logs:'+d.flowLogs.length,
      'Agent Token:'+(d.agent.tokenStatus === 'active' ? '✅' : '⏳'),
      'Uptime:'+Math.floor(d.server.uptime)+'s',
    ].map(s => { const [l,v] = s.split(':'); return '<div class="stat"><div class="stat-num">'+v+'</div><div class="stat-label">'+l+'</div></div>'; }).join('');

    // Tools
    const toolNames = d.discovery.toolNames || [];
    if (toolNames.length) {
      const toolsRes = await fetch('/mcp/tools');
      const toolsData = await toolsRes.json();
      document.getElementById('toolsList').innerHTML = toolsData.tools.map(t =>
        '<div class="tool-card"><h4>🔧 '+t.name+'</h4><div class="tool-desc">'+t.description+'</div></div>'
      ).join('');
    } else {
      document.getElementById('toolsList').innerHTML = '<p style="color:#555;text-align:center;padding:20px">No tools discovered yet. Waiting for Gateway...</p>';
    }

    // Flow logs
    if (d.flowLogs.length) {
      document.getElementById('flowLogsList').innerHTML = d.flowLogs.slice().reverse().map(l =>
        '<div class="log-entry"><span class="log-time">'+new Date(l.timestamp).toLocaleTimeString()+'</span>' +
        '<span class="log-badge '+(l.status||'info')+'">'+l.step+'</span>' +
        '<span style="color:#888;font-size:0.78rem">'+(l.detail || l.error || l.tool || l.method+' '+l.path || '')+'</span>' +
        (l.latency ? '<span style="color:#666;font-size:0.72rem">'+l.latency+'ms</span>' : '') +
        '</div>'
      ).join('');
    } else {
      document.getElementById('flowLogsList').innerHTML = '<p style="color:#555;text-align:center;padding:20px">No flow logs yet. Send a chat message to see logs.</p>';
    }

    // Chat
    if (d.chat.recentMessages.length) {
      document.getElementById('chatList').innerHTML = d.chat.recentMessages.slice().reverse().map(c =>
        '<div style="margin-bottom:16px;background:rgba(0,0,0,0.15);border-radius:12px;padding:16px;border:1px solid rgba(255,255,255,0.04)">' +
        '<div style="font-size:0.78rem;color:#fbbf24;margin-bottom:6px">User: '+c.userMessage+'</div>' +
        '<div style="font-size:0.78rem;color:#888">'+new Date(c.timestamp).toLocaleString()+'</div>' +
        '</div>'
      ).join('');
    } else {
      document.getElementById('chatList').innerHTML = '<p style="color:#555;text-align:center;padding:20px">No chat messages yet.</p>';
    }
  } catch(e) { console.error(e); }
}
loadData(); setInterval(loadData, 5000);

// SSE
const evtSource = new EventSource('/admin/api/events');
evtSource.onmessage = () => loadData();
</script>
</body></html>`;
}

// ══════════════════════════════════════════════════════════════
// START
// ══════════════════════════════════════════════════════════════
app.listen(PORT, async () => {
    console.log('🤖 MCP Server running at http://localhost:' + PORT);
    console.log('   Admin dashboard: http://localhost:' + PORT + '/admin');
    console.log('   MCP tools:       http://localhost:' + PORT + '/mcp/tools');
    console.log('   Chat endpoint:   http://localhost:' + PORT + '/agent/chat');

    await acquireAgentToken();
    await discoverAPIs();
});

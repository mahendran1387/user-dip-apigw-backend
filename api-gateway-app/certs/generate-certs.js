/**
 * Certificate Generator for mTLS Demo
 * ────────────────────────────────────
 * Generates a self-signed CA and signed certs for the Gateway and Backend.
 *
 * Chain of trust:
 *   CA (root)
 *     ├── gateway-client.pem  (Gateway uses this to authenticate TO the Backend)
 *     └── backend-server.pem  (Backend uses this for its HTTPS server)
 */

const forge = require('node-forge');
const fs = require('fs');
const path = require('path');

const CERTS_DIR = __dirname;

// ── Helper: create a key pair ──────────────────────────────
function generateKeyPair() {
    return forge.pki.rsa.generateKeyPair({ bits: 2048, workers: -1 });
}

// ── Helper: set certificate attributes ─────────────────────
function setAttrs(cert, cn, org) {
    const attrs = [
        { name: 'commonName', value: cn },
        { name: 'organizationName', value: org || 'API Gateway Demo' },
        { name: 'countryName', value: 'AE' },
        { name: 'stateOrProvinceName', value: 'Dubai' },
        { name: 'localityName', value: 'Dubai' },
    ];
    cert.setSubject(attrs);
    return attrs;
}

// ══════════════════════════════════════════════════════════════
// 1. Generate CA (Certificate Authority)
// ══════════════════════════════════════════════════════════════
console.log('🔐 Generating Certificate Authority (CA)...');
const caKeys = generateKeyPair();
const caCert = forge.pki.createCertificate();
caCert.publicKey = caKeys.publicKey;
caCert.serialNumber = '01';
caCert.validity.notBefore = new Date();
caCert.validity.notAfter = new Date();
caCert.validity.notAfter.setFullYear(caCert.validity.notBefore.getFullYear() + 5);

const caAttrs = setAttrs(caCert, 'Demo mTLS CA', 'API Gateway Demo CA');
caCert.setIssuer(caAttrs); // self-signed: issuer = subject

caCert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
]);

caCert.sign(caKeys.privateKey, forge.md.sha256.create());
console.log('   ✅ CA created: CN="Demo mTLS CA", valid 5 years');

// ══════════════════════════════════════════════════════════════
// 2. Generate Gateway Client Certificate
// ══════════════════════════════════════════════════════════════
console.log('🚪 Generating Gateway Client Certificate...');
const gwKeys = generateKeyPair();
const gwCert = forge.pki.createCertificate();
gwCert.publicKey = gwKeys.publicKey;
gwCert.serialNumber = '02';
gwCert.validity.notBefore = new Date();
gwCert.validity.notAfter = new Date();
gwCert.validity.notAfter.setFullYear(gwCert.validity.notBefore.getFullYear() + 2);

setAttrs(gwCert, 'api-gateway-client', 'API Gateway Service');
gwCert.setIssuer(caCert.subject.attributes); // signed by CA

gwCert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', clientAuth: true }, // This cert is for CLIENT authentication
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: true },
]);

gwCert.sign(caKeys.privateKey, forge.md.sha256.create()); // signed by CA's private key
console.log('   ✅ Gateway client cert: CN="api-gateway-client", extKeyUsage=clientAuth');

// ══════════════════════════════════════════════════════════════
// 3. Generate Backend Server Certificate
// ══════════════════════════════════════════════════════════════
console.log('⚙️  Generating Backend Server Certificate...');
const beKeys = generateKeyPair();
const beCert = forge.pki.createCertificate();
beCert.publicKey = beKeys.publicKey;
beCert.serialNumber = '03';
beCert.validity.notBefore = new Date();
beCert.validity.notAfter = new Date();
beCert.validity.notAfter.setFullYear(beCert.validity.notBefore.getFullYear() + 2);

setAttrs(beCert, 'backend-server', 'Backend API Service');
beCert.setIssuer(caCert.subject.attributes); // signed by CA

beCert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true }, // This cert is for SERVER authentication
    {
        name: 'subjectAltName', altNames: [
            { type: 2, value: 'localhost' },         // DNS: localhost
            { type: 7, ip: '127.0.0.1' },            // IP: 127.0.0.1
        ]
    },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: true },
]);

beCert.sign(caKeys.privateKey, forge.md.sha256.create());
console.log('   ✅ Backend server cert: CN="backend-server", SAN=[localhost, 127.0.0.1]');

// ══════════════════════════════════════════════════════════════
// 4. Write PEM files
// ══════════════════════════════════════════════════════════════
const files = {
    'ca-cert.pem': forge.pki.certificateToPem(caCert),
    'ca-key.pem': forge.pki.privateKeyToPem(caKeys.privateKey),
    'gateway-client-cert.pem': forge.pki.certificateToPem(gwCert),
    'gateway-client-key.pem': forge.pki.privateKeyToPem(gwKeys.privateKey),
    'backend-server-cert.pem': forge.pki.certificateToPem(beCert),
    'backend-server-key.pem': forge.pki.privateKeyToPem(beKeys.privateKey),
};

console.log('\n📁 Writing PEM files to certs/ ...');
Object.entries(files).forEach(([name, content]) => {
    const filePath = path.join(CERTS_DIR, name);
    fs.writeFileSync(filePath, content);
    console.log('   → ' + name);
});

// ══════════════════════════════════════════════════════════════
// 5. Print summary
// ══════════════════════════════════════════════════════════════
console.log(`
╔══════════════════════════════════════════════════════╗
║  🔐  mTLS Certificates Generated Successfully!      ║
╠══════════════════════════════════════════════════════╣
║                                                      ║
║  Certificate Chain:                                  ║
║    🏛️  CA (Demo mTLS CA)                             ║
║      ├── 🚪 Gateway Client Cert (clientAuth)         ║
║      └── ⚙️  Backend Server Cert (serverAuth)        ║
║                                                      ║
║  Files:                                              ║
║    ca-cert.pem / ca-key.pem                          ║
║    gateway-client-cert.pem / gateway-client-key.pem  ║
║    backend-server-cert.pem / backend-server-key.pem  ║
║                                                      ║
║  How mTLS works:                                     ║
║    1. Backend starts HTTPS with backend-server-cert   ║
║    2. Backend trusts only certs signed by ca-cert     ║
║    3. Gateway connects with gateway-client-cert       ║
║    4. Backend verifies Gateway's cert → allows conn   ║
║    5. Untrusted clients → TLS handshake REJECTED     ║
║                                                      ║
╚══════════════════════════════════════════════════════╝
`);

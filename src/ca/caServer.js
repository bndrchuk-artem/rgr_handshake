'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const {
  generateRsaKeyPair,
  createRootCaCert,
  signCsr,
  verifyX509Certificate,
  normalizeSerial,
} = require('../shared/certUtils');

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

/**
 * Loads an existing Root CA keypair/certificate from disk or generates a new one.
 * @param {string} certsDir
 * @returns {{
 *   caPrivateKeyPem: string,
 *   caCertPem: string,
 *   subject: string,
 *   serialNumber: string,
 *   validFrom: string,
 *   validTo: string,
 *   fingerprint256: string,
 *   createdNew: boolean
 * }}
 */
function ensureRootCa(certsDir) {
  fs.mkdirSync(certsDir, { recursive: true });
  const keyPath = path.join(certsDir, 'ca.key');
  const certPath = path.join(certsDir, 'ca.crt');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    const caPrivateKeyPem = fs.readFileSync(keyPath, 'utf8');
    const caCertPem = fs.readFileSync(certPath, 'utf8');
    const x509 = new crypto.X509Certificate(caCertPem);
    const now = Date.now();
    if (now >= Date.parse(x509.validFrom) && now <= Date.parse(x509.validTo)) {
      return {
        caPrivateKeyPem,
        caCertPem,
        subject: x509.subject.replace(/\n/g, ', '),
        serialNumber: normalizeSerial(x509.serialNumber),
        validFrom: x509.validFrom,
        validTo: x509.validTo,
        fingerprint256: x509.fingerprint256,
        createdNew: false,
      };
    }
  }

  const { publicKeyPem, privateKeyPem } = generateRsaKeyPair();
  const root = createRootCaCert({
    privateKeyPem,
    publicKeyPem,
    commonName: 'KPI RGR Root CA',
    org: 'KPI FICT IM-33',
    validDays: 365,
  });

  fs.writeFileSync(keyPath, privateKeyPem, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(certPath, root.certPem, 'utf8');

  const x509 = new crypto.X509Certificate(root.certPem);
  return {
    caPrivateKeyPem: privateKeyPem,
    caCertPem: root.certPem,
    subject: x509.subject.replace(/\n/g, ', '),
    serialNumber: root.serialNumber,
    validFrom: root.validFrom,
    validTo: root.validTo,
    fingerprint256: root.fingerprint256,
    createdNew: true,
  };
}

/**
 * Reads and parses a JSON HTTP request body up to MAX_BODY_BYTES.
 * @param {http.IncomingMessage} req
 * @returns {Promise<object>}
 */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => reject(err));
  });
}

/**
 * Sends a JSON HTTP response.
 * @param {http.ServerResponse} res
 * @param {number} statusCode
 * @param {object} payload
 */
function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

/**
 * Starts the standalone Certificate Authority HTTP server.
 * @param {object} [options]
 * @param {string} [options.host]
 * @param {number} [options.port]
 * @param {string} [options.certsDir]
 * @param {boolean} [options.quiet]
 * @returns {Promise<{ server: http.Server, host: string, port: number, rootCa: object, issuedCerts: Map, revokedSerials: Set }>}
 */
function startCaServer(options = {}) {
  const host = options.host || process.env.CA_HOST || '127.0.0.1';
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.CA_PORT || 4000);
  const certsDir = options.certsDir || path.resolve(__dirname, '../../certs/ca');
  const quiet = Boolean(options.quiet);

  const log = (...args) => {
    if (!quiet) console.log(...args);
  };

  const rootCa = ensureRootCa(certsDir);
  const issuedCerts = new Map();
  const revokedSerials = new Set();

  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, `http://${host}`).pathname;

    try {
      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          entity: 'CA',
          subject: rootCa.subject,
          serialNumber: rootCa.serialNumber,
          fingerprint256: rootCa.fingerprint256,
          issuedCount: issuedCerts.size,
        });
      }

      if (req.method === 'GET' && pathname === '/root-cert') {
        log('[CA] Видано кореневий сертифікат (GET /root-cert)');
        return sendJson(res, 200, {
          caCertPem: rootCa.caCertPem,
          subject: rootCa.subject,
          fingerprint256: rootCa.fingerprint256,
        });
      }

      if (req.method === 'POST' && pathname === '/issue') {
        const body = await readJsonBody(req);
        if (!body.csrPem || typeof body.csrPem !== 'string') {
          return sendJson(res, 400, { error: 'csrPem is required' });
        }

        const sanDns = Array.isArray(body.sanDns) && body.sanDns.length ? body.sanDns : ['localhost'];
        const sanIps = Array.isArray(body.sanIps) && body.sanIps.length ? body.sanIps : ['127.0.0.1'];

        const issued = signCsr({
          csrPem: body.csrPem,
          caCertPem: rootCa.caCertPem,
          caPrivateKeyPem: rootCa.caPrivateKeyPem,
          validDays: 90,
          sanDns,
          sanIps,
        });

        issuedCerts.set(issued.serialNumber, {
          serialNumber: issued.serialNumber,
          subject: issued.subject.replace(/\n/g, ', '),
          validFrom: issued.validFrom,
          validTo: issued.validTo,
          fingerprint256: issued.fingerprint256,
          issuedAt: new Date().toISOString(),
        });

        log(`[CA] Підписано новий X.509-сертифікат сервера (POST /issue):`);
        log(`     Subject:     ${issued.subject.replace(/\n/g, ', ')}`);
        log(`     Serial:      ${issued.serialNumber}`);
        log(`     Fingerprint: ${issued.fingerprint256}`);
        log(`     Valid Until: ${issued.validTo}`);

        return sendJson(res, 201, {
          certPem: issued.certPem,
          caCertPem: rootCa.caCertPem,
          serialNumber: issued.serialNumber,
          validFrom: issued.validFrom,
          validTo: issued.validTo,
          fingerprint256: issued.fingerprint256,
        });
      }

      if (req.method === 'POST' && pathname === '/verify') {
        const body = await readJsonBody(req);
        if (!body.certPem || typeof body.certPem !== 'string') {
          return sendJson(res, 400, { valid: false, error: 'certPem is required' });
        }

        const result = verifyX509Certificate({
          certPem: body.certPem,
          caCertPem: rootCa.caCertPem,
          expectedHost: body.expectedHost,
        });

        const issuedByRegistry = issuedCerts.has(result.details.serialNumber);
        const notRevoked = !revokedSerials.has(result.details.serialNumber);
        const valid = result.valid && issuedByRegistry && notRevoked;

        const reasons = [];
        if (result.reason) reasons.push(result.reason);
        if (!issuedByRegistry) reasons.push('certificate serial is not registered in CA');
        if (!notRevoked) reasons.push('certificate has been revoked');

        const responsePayload = {
          valid,
          checks: {
            ...result.checks,
            issuedByRegistry,
            notRevoked,
          },
          details: {
            ...result.details,
            subject: result.details.subject.replace(/\n/g, ', '),
            issuer: result.details.issuer.replace(/\n/g, ', '),
          },
          reason: reasons.length ? reasons.join('; ') : null,
        };

        log(`[CA] Запит на перевірку сертифіката (POST /verify):`);
        log(`     Serial:        ${responsePayload.details.serialNumber}`);
        log(`     Expected Host: ${body.expectedHost || '(не вказано)'}`);
        log(`     Checks:        ${JSON.stringify(responsePayload.checks)}`);
        log(`     Результат:     ${valid ? 'VALID (довірений)' : `INVALID (${responsePayload.reason})`}`);

        return sendJson(res, 200, responsePayload);
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const status = err.statusCode || 400;
      log(`[CA] Помилка обробки ${req.method} ${pathname}: ${err.message}`);
      return sendJson(res, status, { error: err.message });
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      log('============================================================');
      log('[CA] Центр сертифікації (Certificate Authority) запущено');
      log(`[CA] Режим Root CA: ${rootCa.createdNew ? 'згенеровано нову пару ключів і сертифікат' : 'завантажено існуючий Root CA з диска'}`);
      log(`[CA] Subject:       ${rootCa.subject}`);
      log(`[CA] Serial Number: ${rootCa.serialNumber}`);
      log(`[CA] Valid From:    ${rootCa.validFrom}`);
      log(`[CA] Valid To:      ${rootCa.validTo}`);
      log(`[CA] SHA-256 FP:    ${rootCa.fingerprint256}`);
      log(`[CA] HTTP API:      http://${addr.address}:${addr.port}`);
      log('[CA] Ендпоінти:    GET /health, GET /root-cert, POST /issue, POST /verify');
      log('============================================================');

      resolve({
        server,
        host: addr.address,
        port: addr.port,
        rootCa,
        issuedCerts,
        revokedSerials,
      });
    });
  });
}

if (require.main === module) {
  startCaServer().catch((err) => {
    console.error('[CA] Критична помилка запуску:', err);
    process.exit(1);
  });
}

module.exports = {
  startCaServer,
  ensureRootCa,
};

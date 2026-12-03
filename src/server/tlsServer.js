'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const {
  generateRsaKeyPair,
  createCsr,
  normalizeSerial,
} = require('../shared/certUtils');
const { sendFrame, attachFrameParser } = require('../shared/framing');
const {
  READY_MESSAGE,
  generateRandomBytesHex,
  decryptPremaster,
  deriveSessionKey,
  encryptJson,
  decryptJson,
} = require('../shared/cryptoProtocol');

const STATES = Object.freeze({
  AWAITING_CLIENT_HELLO: 'AWAITING_CLIENT_HELLO',
  AWAITING_PREMASTER: 'AWAITING_PREMASTER',
  AWAITING_CLIENT_FINISHED: 'AWAITING_CLIENT_FINISHED',
  ESTABLISHED: 'ESTABLISHED',
});

/**
 * Generates an RSA-2048 key pair and CSR, then requests an X.509v3 certificate from the CA.
 * @param {object} opts
 * @param {string} opts.caUrl
 * @param {string} opts.certsDir
 * @param {string} [opts.commonName]
 * @returns {Promise<{
 *   privateKeyPem: string,
 *   publicKeyPem: string,
 *   certPem: string,
 *   caCertPem: string,
 *   serialNumber: string,
 *   subject: string,
 *   issuer: string,
 *   validFrom: string,
 *   validTo: string,
 *   fingerprint256: string
 * }>}
 */
async function provisionServerCertificate({ caUrl, certsDir, commonName = 'localhost' }) {
  fs.mkdirSync(certsDir, { recursive: true });

  const { publicKeyPem, privateKeyPem } = generateRsaKeyPair();
  const csrPem = createCsr({
    privateKeyPem,
    publicKeyPem,
    commonName,
    org: 'KPI RGR TLS Server',
  });

  const res = await fetch(`${caUrl}/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      csrPem,
      sanDns: ['localhost'],
      sanIps: ['127.0.0.1'],
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`CA /issue failed with HTTP ${res.status}: ${errText}`);
  }

  const data = await res.json();
  fs.writeFileSync(path.join(certsDir, 'server.key'), privateKeyPem, {
    encoding: 'utf8',
    mode: 0o600,
  });
  fs.writeFileSync(path.join(certsDir, 'server.crt'), data.certPem, 'utf8');

  const x509 = new crypto.X509Certificate(data.certPem);
  return {
    privateKeyPem,
    publicKeyPem,
    certPem: data.certPem,
    caCertPem: data.caCertPem,
    serialNumber: normalizeSerial(x509.serialNumber),
    subject: x509.subject.replace(/\n/g, ', '),
    issuer: x509.issuer.replace(/\n/g, ', '),
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    fingerprint256: x509.fingerprint256,
  };
}

/**
 * Formats a short preview of base64/text strings for clean terminal logging.
 * @param {string} value
 * @param {number} [maxLen=48]
 * @returns {string}
 */
function preview(value, maxLen = 48) {
  if (typeof value !== 'string') return '';
  return value.length > maxLen ? `${value.slice(0, maxLen)}... (${value.length} chars)` : value;
}

/**
 * Starts the standalone TCP TLS server.
 * @param {object} [options]
 * @param {string} [options.host]
 * @param {number} [options.port]
 * @param {string} [options.caUrl]
 * @param {string} [options.certsDir]
 * @param {string} [options.receivedDir]
 * @param {boolean} [options.quiet]
 * @returns {Promise<{ server: net.Server, host: string, port: number, certInfo: object }>}
 */
async function startTlsServer(options = {}) {
  const host = options.host || process.env.TLS_HOST || '127.0.0.1';
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.TLS_PORT || 5000);
  const caUrl = (options.caUrl || process.env.CA_URL || 'http://127.0.0.1:4000').replace(/\/+$/, '');
  const certsDir = options.certsDir || path.resolve(__dirname, '../../certs/server');
  const receivedDir = options.receivedDir || path.resolve(__dirname, '../../received_files');
  const quiet = Boolean(options.quiet);

  const log = (...args) => {
    if (!quiet) console.log(...args);
  };

  fs.mkdirSync(receivedDir, { recursive: true });
  const certInfo = await provisionServerCertificate({ caUrl, certsDir, commonName: 'localhost' });

  let connectionCounter = 0;

  const server = net.createServer((socket) => {
    const connId = ++connectionCounter;
    const remoteAddr = `${socket.remoteAddress}:${socket.remotePort}`;
    const prefix = `[SERVER #${connId}]`;

    const ctx = {
      state: STATES.AWAITING_CLIENT_HELLO,
      clientRandom: null,
      serverRandom: null,
      premaster: null,
      sessionKey: null,
    };

    log('------------------------------------------------------------');
    log(`${prefix} Нове TCP-з'єднання від ${remoteAddr}`);

    const failConnection = (reason) => {
      log(`${prefix} [ПОМИЛКА] ${reason}`);
      sendFrame(socket, { type: 'ERROR', message: reason });
      socket.end();
    };

    attachFrameParser(
      socket,
      (msg) => {
        if (!msg || typeof msg.type !== 'string') {
          return failConnection('Отримано некоректне повідомлення без поля type');
        }

        switch (ctx.state) {
          case STATES.AWAITING_CLIENT_HELLO: {
            if (msg.type !== 'CLIENT_HELLO') {
              return failConnection(`Очікувався CLIENT_HELLO, отримано ${msg.type}`);
            }
            if (typeof msg.clientRandom !== 'string' || !/^[0-9a-fA-F]{64}$/.test(msg.clientRandom)) {
              return failConnection('Некоректний clientRandom (очікується 64 hex-символи)');
            }

            ctx.clientRandom = msg.clientRandom.toLowerCase();
            log(`${prefix} [Етап 1] Отримано CLIENT_HELLO:`);
            log(`           Greeting:     "${msg.greeting || ''}"`);
            log(`           clientRandom: ${ctx.clientRandom}`);

            // Stage 2: ServerHello + CA-signed X.509 certificate
            ctx.serverRandom = generateRandomBytesHex(32);
            ctx.state = STATES.AWAITING_PREMASTER;

            sendFrame(socket, {
              type: 'SERVER_HELLO',
              greeting: 'привіт сервера',
              serverRandom: ctx.serverRandom,
              certPem: certInfo.certPem,
            });

            log(`${prefix} [Етап 2] Надіслано SERVER_HELLO + X.509-сертифікат:`);
            log(`           Greeting:     "привіт сервера"`);
            log(`           serverRandom: ${ctx.serverRandom}`);
            log(`           Cert Serial:  ${certInfo.serialNumber}`);
            break;
          }

          case STATES.AWAITING_PREMASTER: {
            if (msg.type !== 'PREMASTER_EXCHANGE') {
              return failConnection(`Очікувався PREMASTER_EXCHANGE, отримано ${msg.type}`);
            }
            if (typeof msg.encryptedPremaster !== 'string' || !msg.encryptedPremaster) {
              return failConnection('Відсутній encryptedPremaster');
            }

            log(`${prefix} [Етап 4] Отримано зашифрований premaster (RSA-OAEP):`);
            log(`           Encrypted (base64): ${preview(msg.encryptedPremaster, 56)}`);

            try {
              ctx.premaster = decryptPremaster(msg.encryptedPremaster, certInfo.privateKeyPem);
            } catch (err) {
              return failConnection(`Не вдалося розшифрувати premaster: ${err.message}`);
            }

            if (!/^[0-9a-fA-F]{64}$/.test(ctx.premaster)) {
              return failConnection('Розшифрований premaster має некоректний формат');
            }

            log(`${prefix} [Етап 4] Розшифровано premaster приватним ключем сервера:`);
            log(`           premaster: ${ctx.premaster}`);

            // Stage 5: Derive 256-bit session key via HKDF-SHA256
            ctx.sessionKey = deriveSessionKey(ctx.clientRandom, ctx.serverRandom, ctx.premaster);
            ctx.state = STATES.AWAITING_CLIENT_FINISHED;

            log(`${prefix} [Етап 5] Згенеровано сеансовий ключ (HKDF-SHA256, 256 біт):`);
            log(`           sessionKey: ${ctx.sessionKey.toString('hex')}`);
            break;
          }

          case STATES.AWAITING_CLIENT_FINISHED: {
            if (msg.type !== 'CLIENT_FINISHED') {
              return failConnection(`Очікувався CLIENT_FINISHED, отримано ${msg.type}`);
            }

            let finishedPayload;
            try {
              finishedPayload = decryptJson(ctx.sessionKey, msg.encrypted, 'handshake-finished');
            } catch (err) {
              return failConnection(`Помилка автентифікації/розшифрування CLIENT_FINISHED: ${err.message}`);
            }

            if (!finishedPayload || finishedPayload.role !== 'client' || finishedPayload.message !== READY_MESSAGE) {
              return failConnection('Невірне повідомлення готовності клієнта');
            }

            log(`${prefix} [Етап 6] Перевірено CLIENT_FINISHED (AES-256-GCM):`);
            log(`           IV:         ${msg.encrypted.iv}`);
            log(`           AuthTag:    ${msg.encrypted.authTag}`);
            log(`           Ciphertext: ${preview(msg.encrypted.ciphertext)}`);
            log(`           Decrypted:  role=${finishedPayload.role}, message="${finishedPayload.message}"`);

            // Send SERVER_FINISHED encrypted with the same session key
            const serverFinishedEnc = encryptJson(
              ctx.sessionKey,
              {
                role: 'server',
                message: READY_MESSAGE,
                timestamp: new Date().toISOString(),
              },
              'handshake-finished'
            );

            sendFrame(socket, {
              type: 'SERVER_FINISHED',
              encrypted: serverFinishedEnc,
            });

            ctx.state = STATES.ESTABLISHED;
            log(`${prefix} [Етап 6] Надіслано SERVER_FINISHED (повідомлення "${READY_MESSAGE}", зашифроване сеансовим ключем)`);
            log(`${prefix} [Етап 7] Рукостискання завершено! Захищений канал AES-256-GCM активний.`);
            break;
          }

          case STATES.ESTABLISHED: {
            if (msg.type !== 'SECURE_DATA') {
              return failConnection(`У стані ESTABLISHED очікується SECURE_DATA, отримано ${msg.type}`);
            }

            log(`${prefix} [Етап 7 / SECURE_DATA] Отримано зашифрований пакет:`);
            log(`           IV:         ${msg.encrypted?.iv}`);
            log(`           AuthTag:    ${msg.encrypted?.authTag}`);
            log(`           Ciphertext: ${preview(msg.encrypted?.ciphertext, 64)}`);

            let data;
            try {
              data = decryptJson(ctx.sessionKey, msg.encrypted, 'secure-channel');
            } catch (err) {
              return failConnection(`Помилка розшифрування/цілісності SECURE_DATA: ${err.message}`);
            }

            if (data.kind === 'chat') {
              log(`${prefix} [CHAT <-] Розшифроване повідомлення: "${data.text}"`);
              const replyObj = {
                kind: 'chat_ack',
                text: `Сервер отримав повідомлення: "${data.text}"`,
                serverTime: new Date().toISOString(),
              };
              const replyEnc = encryptJson(ctx.sessionKey, replyObj, 'secure-channel');
              sendFrame(socket, { type: 'SECURE_DATA', encrypted: replyEnc });
              log(`${prefix} [CHAT ->] Надіслано зашифроване підтвердження (chat_ack)`);
            } else if (data.kind === 'file') {
              const rawBase = path.basename(String(data.fileName || 'received.txt'));
              const safeName = rawBase && rawBase !== '.' && rawBase !== '..' ? rawBase : 'received.txt';
              const fileBuf = Buffer.from(String(data.contentBase64 || ''), 'base64');
              const sha256 = crypto.createHash('sha256').update(fileBuf).digest('hex');
              const destPath = path.join(receivedDir, safeName);

              fs.writeFileSync(destPath, fileBuf);
              const textPreview = fileBuf.toString('utf8').slice(0, 200);

              log(`${prefix} [FILE <-] Отримано та збережено файл:`);
              log(`           Ім'я:      ${safeName}`);
              log(`           Шлях:      ${destPath}`);
              log(`           Розмір:    ${fileBuf.length} байт`);
              log(`           SHA-256:   ${sha256}`);
              log(`           Вміст (перші 200 символів): ${JSON.stringify(textPreview)}`);

              const ackObj = {
                kind: 'file_ack',
                fileName: data.fileName,
                savedAs: safeName,
                sizeBytes: fileBuf.length,
                sha256,
                serverTime: new Date().toISOString(),
              };
              const ackEnc = encryptJson(ctx.sessionKey, ackObj, 'secure-channel');
              sendFrame(socket, { type: 'SECURE_DATA', encrypted: ackEnc });
              log(`${prefix} [FILE ->] Надіслано зашифроване підтвердження (file_ack)`);
            } else {
              return failConnection(`Невідомий тип даних у захищеному каналі: ${data.kind}`);
            }
            break;
          }

          default:
            failConnection(`Невідомий стан з'єднання: ${ctx.state}`);
        }
      },
      (err) => {
        failConnection(`Помилка TCP-фреймінгу: ${err.message}`);
      }
    );

    socket.on('close', () => {
      log(`${prefix} З'єднання закрито (${remoteAddr})`);
    });

    socket.on('error', (err) => {
      log(`${prefix} Помилка сокета: ${err.message}`);
    });
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      log('============================================================');
      log('[SERVER] TLS-сервер запущено та отримано X.509-сертифікат від CA');
      log(`[SERVER] CA URL:       ${caUrl}`);
      log(`[SERVER] Subject:      ${certInfo.subject}`);
      log(`[SERVER] Issuer:       ${certInfo.issuer}`);
      log(`[SERVER] Serial:       ${certInfo.serialNumber}`);
      log(`[SERVER] Valid From:   ${certInfo.validFrom}`);
      log(`[SERVER] Valid To:     ${certInfo.validTo}`);
      log(`[SERVER] SHA-256 FP:   ${certInfo.fingerprint256}`);
      log(`[SERVER] TCP Listen:   ${addr.address}:${addr.port}`);
      log(`[SERVER] Received Dir: ${receivedDir}`);
      log('============================================================');

      resolve({
        server,
        host: addr.address,
        port: addr.port,
        certInfo,
      });
    });
  });
}

if (require.main === module) {
  startTlsServer().catch((err) => {
    console.error('[SERVER] Критична помилка запуску:', err.message);
    process.exit(1);
  });
}

module.exports = {
  STATES,
  provisionServerCertificate,
  startTlsServer,
};

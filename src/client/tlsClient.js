'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { verifyX509Certificate, normalizeSerial } = require('../shared/certUtils');
const { sendFrame, attachFrameParser } = require('../shared/framing');
const {
  READY_MESSAGE,
  generateRandomBytesHex,
  encryptPremaster,
  deriveSessionKey,
  encryptJson,
  decryptJson,
} = require('../shared/cryptoProtocol');

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB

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
 * Connects to the TLS server, verifies its X.509 certificate with the separate CA,
 * and completes all 7 stages of the TLS/SSL handshake.
 * @param {object} [options]
 * @param {string} [options.host]
 * @param {number} [options.port]
 * @param {string} [options.caUrl]
 * @param {string} [options.expectedHost]
 * @param {boolean} [options.quiet]
 * @param {(payload: object) => void} [options.onSecureMessage]
 * @param {(err: Error) => void} [options.onError]
 * @param {() => void} [options.onClose]
 * @returns {Promise<object>} Active secure session object.
 */
async function connectAndHandshake(options = {}) {
  const host = options.host || process.env.TLS_HOST || '127.0.0.1';
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.TLS_PORT || 5000);
  const caUrl = (options.caUrl || process.env.CA_URL || 'http://127.0.0.1:4000').replace(/\/+$/, '');
  const expectedHost = options.expectedHost || process.env.EXPECTED_HOST || 'localhost';
  const quiet = Boolean(options.quiet);

  const log = (...args) => {
    if (!quiet) console.log(...args);
  };

  log('============================================================');
  log(`[CLIENT] Підключення до TLS-сервера ${host}:${port} (CA: ${caUrl})...`);

  const socket = net.createConnection({ host, port });

  await new Promise((resolve, reject) => {
    const onErr = (err) => reject(new Error(`Не вдалося підключитися до сервера ${host}:${port}: ${err.message}`));
    socket.once('error', onErr);
    socket.once('connect', () => {
      socket.off('error', onErr);
      resolve();
    });
  });

  const frameQueue = [];
  let frameWaiter = null;
  let established = false;
  let sessionKey = null;

  const ackQueue = [];
  let ackWaiter = null;
  const pendingFileShaByName = new Map();

  const rejectPendingWaiters = (err) => {
    if (frameWaiter) {
      const w = frameWaiter;
      frameWaiter = null;
      w.reject(err);
    }
    if (ackWaiter) {
      const w = ackWaiter;
      ackWaiter = null;
      w.reject(err);
    }
  };

  const nextFrame = () => {
    if (frameQueue.length > 0) {
      return Promise.resolve(frameQueue.shift());
    }
    return new Promise((resolve, reject) => {
      frameWaiter = { resolve, reject };
    });
  };

  attachFrameParser(
    socket,
    (msg) => {
      if (!established) {
        if (frameWaiter) {
          const w = frameWaiter;
          frameWaiter = null;
          w.resolve(msg);
        } else {
          frameQueue.push(msg);
        }
        return;
      }

      if (msg && msg.type === 'ERROR') {
        const err = new Error(`Помилка від сервера: ${msg.message}`);
        if (typeof options.onError === 'function') options.onError(err);
        return;
      }

      if (msg && msg.type === 'SECURE_DATA') {
        let decrypted;
        try {
          decrypted = decryptJson(sessionKey, msg.encrypted, 'secure-channel');
        } catch (err) {
          const decErr = new Error(`Помилка розшифрування вхідного пакета: ${err.message}`);
          if (typeof options.onError === 'function') options.onError(decErr);
          return;
        }

        if (decrypted.kind === 'file_ack') {
          const localSha = pendingFileShaByName.get(decrypted.fileName) || pendingFileShaByName.get(decrypted.savedAs);
          if (localSha) {
            decrypted.integrityVerified = localSha === decrypted.sha256;
            pendingFileShaByName.delete(decrypted.fileName);
          }
        }

        if (typeof options.onSecureMessage === 'function') {
          options.onSecureMessage(decrypted, msg.encrypted);
        }

        if (ackWaiter) {
          const w = ackWaiter;
          ackWaiter = null;
          w.resolve(decrypted);
        } else {
          ackQueue.push(decrypted);
        }
      }
    },
    (err) => {
      rejectPendingWaiters(err);
      if (typeof options.onError === 'function') options.onError(err);
    }
  );

  socket.on('close', () => {
    rejectPendingWaiters(new Error('TCP-з\'єднання закрито'));
    if (typeof options.onClose === 'function') options.onClose();
  });

  socket.on('error', (err) => {
    rejectPendingWaiters(err);
    if (typeof options.onError === 'function') options.onError(err);
  });

  try {
    // Stage 1: CLIENT_HELLO
    const clientRandom = generateRandomBytesHex(32);
    sendFrame(socket, {
      type: 'CLIENT_HELLO',
      greeting: 'привіт',
      clientRandom,
    });
    log('[CLIENT] [Етап 1] Надіслано CLIENT_HELLO:');
    log('          Greeting:     "привіт"');
    log(`          clientRandom: ${clientRandom}`);

    // Stage 2: SERVER_HELLO + X.509 certificate
    const serverHello = await nextFrame();
    if (!serverHello || serverHello.type === 'ERROR') {
      throw new Error(serverHello?.message || 'Сервер відхилив CLIENT_HELLO');
    }
    if (serverHello.type !== 'SERVER_HELLO') {
      throw new Error(`Очікувався SERVER_HELLO, отримано ${serverHello.type}`);
    }
    if (typeof serverHello.serverRandom !== 'string' || !/^[0-9a-fA-F]{64}$/.test(serverHello.serverRandom)) {
      throw new Error('Сервер надіслав некоректний serverRandom');
    }
    if (typeof serverHello.certPem !== 'string' || !serverHello.certPem.includes('BEGIN CERTIFICATE')) {
      throw new Error('Сервер не надав валідний X.509-сертифікат');
    }

    const serverRandom = serverHello.serverRandom.toLowerCase();
    const serverX509 = new crypto.X509Certificate(serverHello.certPem);
    const serverCertDetails = {
      subject: serverX509.subject.replace(/\n/g, ', '),
      issuer: serverX509.issuer.replace(/\n/g, ', '),
      serialNumber: normalizeSerial(serverX509.serialNumber),
      validFrom: serverX509.validFrom,
      validTo: serverX509.validTo,
      fingerprint256: serverX509.fingerprint256,
    };

    log('[CLIENT] [Етап 2] Отримано SERVER_HELLO + X.509-сертифікат:');
    log(`          Greeting:     "${serverHello.greeting}"`);
    log(`          serverRandom: ${serverRandom}`);
    log(`          Cert Subject: ${serverCertDetails.subject}`);
    log(`          Cert Issuer:  ${serverCertDetails.issuer}`);
    log(`          Cert Serial:  ${serverCertDetails.serialNumber}`);

    // Stage 3: Authenticate server certificate via separate CA + local X.509 verification
    log(`[CLIENT] [Етап 3] Автентифікація сертифіката сервера через CA (${caUrl})...`);

    let rootCertRes;
    try {
      rootCertRes = await fetch(`${caUrl}/root-cert`);
    } catch (err) {
      throw new Error(`Не вдалося звернутися до CA (${caUrl}/root-cert): ${err.message}`);
    }
    if (!rootCertRes.ok) {
      throw new Error(`CA /root-cert повернув HTTP ${rootCertRes.status}`);
    }
    const { caCertPem } = await rootCertRes.json();

    const localCheck = verifyX509Certificate({
      certPem: serverHello.certPem,
      caCertPem,
      expectedHost,
    });

    let caVerifyRes;
    try {
      caVerifyRes = await fetch(`${caUrl}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          certPem: serverHello.certPem,
          expectedHost,
        }),
      });
    } catch (err) {
      throw new Error(`Не вдалося перевірити сертифікат у CA (${caUrl}/verify): ${err.message}`);
    }
    if (!caVerifyRes.ok) {
      throw new Error(`CA /verify повернув HTTP ${caVerifyRes.status}`);
    }
    const caVerify = await caVerifyRes.json();

    log(`          Локальна X.509 перевірка: ${JSON.stringify(localCheck.checks)}`);
    log(`          Перевірка в реєстрі CA:   ${JSON.stringify(caVerify.checks)}`);

    if (!localCheck.valid || !caVerify.valid) {
      const reason = caVerify.reason || localCheck.reason || 'Сертифікат не пройшов перевірку';
      throw new Error(`Сертифікат сервера НЕДОВІРЕНИЙ: ${reason}`);
    }

    log('[CLIENT] [Етап 3] Сертифікат сервера ПІДТВЕРДЖЕНО центром сертифікації CA!');
    const serverPublicKeyPem = serverX509.publicKey.export({ type: 'spki', format: 'pem' });

    // Stage 4: Generate premaster and encrypt with server's RSA public key
    const premaster = generateRandomBytesHex(32);
    const encryptedPremaster = encryptPremaster(premaster, serverPublicKeyPem);

    sendFrame(socket, {
      type: 'PREMASTER_EXCHANGE',
      encryptedPremaster,
    });

    log('[CLIENT] [Етап 4] Згенеровано та надіслано premaster (зашифровано RSA-OAEP):');
    log(`          premaster (plain):  ${premaster}`);
    log(`          Encrypted (base64): ${preview(encryptedPremaster, 56)}`);

    // Stage 5: Derive symmetric 256-bit session key
    sessionKey = deriveSessionKey(clientRandom, serverRandom, premaster);
    log('[CLIENT] [Етап 5] Згенеровано сеансовий ключ (HKDF-SHA256, 256 біт):');
    log(`          sessionKey: ${sessionKey.toString('hex')}`);

    // Stage 6: Exchange encrypted "готовий" messages
    const clientFinishedEnc = encryptJson(
      sessionKey,
      {
        role: 'client',
        message: READY_MESSAGE,
        timestamp: new Date().toISOString(),
      },
      'handshake-finished'
    );

    sendFrame(socket, {
      type: 'CLIENT_FINISHED',
      encrypted: clientFinishedEnc,
    });
    log(`[CLIENT] [Етап 6] Надіслано CLIENT_FINISHED (повідомлення "${READY_MESSAGE}", AES-256-GCM):`);
    log(`          IV:         ${clientFinishedEnc.iv}`);
    log(`          AuthTag:    ${clientFinishedEnc.authTag}`);
    log(`          Ciphertext: ${preview(clientFinishedEnc.ciphertext)}`);

    const serverFinished = await nextFrame();
    if (!serverFinished || serverFinished.type === 'ERROR') {
      throw new Error(serverFinished?.message || 'Сервер відхилив CLIENT_FINISHED');
    }
    if (serverFinished.type !== 'SERVER_FINISHED') {
      throw new Error(`Очікувався SERVER_FINISHED, отримано ${serverFinished.type}`);
    }

    const serverFinishedDec = decryptJson(sessionKey, serverFinished.encrypted, 'handshake-finished');
    if (!serverFinishedDec || serverFinishedDec.role !== 'server' || serverFinishedDec.message !== READY_MESSAGE) {
      throw new Error('Сервер надіслав невірне повідомлення готовності');
    }

    log('[CLIENT] [Етап 6] Перевірено SERVER_FINISHED (AES-256-GCM):');
    log(`          Decrypted: role=${serverFinishedDec.role}, message="${serverFinishedDec.message}"`);

    // Stage 7: Handshake complete
    established = true;
    log('[CLIENT] [Етап 7] Рукостискання успішно завершено! Захищений канал AES-256-GCM активний.');
    log('============================================================');

    return {
      socket,
      host,
      port,
      caUrl,
      expectedHost,
      clientRandom,
      serverRandom,
      premaster,
      sessionKey,
      serverCertDetails,
      pendingFileShaByName,
      quiet,
      waitForAck: () => {
        if (ackQueue.length > 0) {
          return Promise.resolve(ackQueue.shift());
        }
        return new Promise((resolve, reject) => {
          ackWaiter = { resolve, reject };
        });
      },
      close: () =>
        new Promise((resolve) => {
          if (socket.destroyed) return resolve();
          socket.once('close', resolve);
          socket.end();
        }),
    };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

/**
 * Encrypts and sends a chat message over the established secure channel.
 * @param {object} session
 * @param {string} text
 * @returns {{ iv: string, authTag: string, ciphertext: string }}
 */
function sendChat(session, text) {
  const encrypted = encryptJson(
    session.sessionKey,
    {
      kind: 'chat',
      text,
      timestamp: new Date().toISOString(),
    },
    'secure-channel'
  );

  if (!session.quiet) {
    console.log(`[CLIENT] [CHAT ->] Надсилання зашифрованого повідомлення (AES-256-GCM):`);
    console.log(`          Plaintext:  "${text}"`);
    console.log(`          IV:         ${encrypted.iv}`);
    console.log(`          AuthTag:    ${encrypted.authTag}`);
    console.log(`          Ciphertext: ${preview(encrypted.ciphertext, 64)}`);
  }

  sendFrame(session.socket, { type: 'SECURE_DATA', encrypted });
  return encrypted;
}

/**
 * Reads a local file, computes SHA-256, encrypts it with AES-256-GCM, and sends it to the server.
 * @param {object} session
 * @param {string} filePathInput
 * @returns {{ fileName: string, sizeBytes: number, sha256: string, encrypted: object }}
 */
function sendFile(session, filePathInput) {
  const cleaned = String(filePathInput || '').trim().replace(/^["']|["']$/g, '');
  if (!cleaned) {
    throw new Error('Вкажіть шлях до файлу: /sendfile <шлях>');
  }

  const resolvedPath = path.resolve(process.cwd(), cleaned);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Файл не знайдено: ${resolvedPath}`);
  }
  const stat = fs.statSync(resolvedPath);
  if (!stat.isFile()) {
    throw new Error(`Вказаний шлях не є файлом: ${resolvedPath}`);
  }
  if (stat.size > MAX_FILE_BYTES) {
    throw new Error(`Файл завеликий (${stat.size} байт; ліміт ${MAX_FILE_BYTES} байт)`);
  }

  const fileBuf = fs.readFileSync(resolvedPath);
  const fileName = path.basename(resolvedPath);
  const sha256 = crypto.createHash('sha256').update(fileBuf).digest('hex');

  session.pendingFileShaByName.set(fileName, sha256);

  const encrypted = encryptJson(
    session.sessionKey,
    {
      kind: 'file',
      fileName,
      sizeBytes: fileBuf.length,
      sha256,
      contentBase64: fileBuf.toString('base64'),
      timestamp: new Date().toISOString(),
    },
    'secure-channel'
  );

  if (!session.quiet) {
    console.log(`[CLIENT] [FILE ->] Надсилання зашифрованого файлу (AES-256-GCM):`);
    console.log(`          Файл:       ${fileName} (${fileBuf.length} байт)`);
    console.log(`          SHA-256:    ${sha256}`);
    console.log(`          IV:         ${encrypted.iv}`);
    console.log(`          AuthTag:    ${encrypted.authTag}`);
    console.log(`          Ciphertext: ${preview(encrypted.ciphertext, 64)}`);
  }

  sendFrame(session.socket, { type: 'SECURE_DATA', encrypted });
  return { fileName, sizeBytes: fileBuf.length, sha256, encrypted };
}

/**
 * Runs the interactive CLI chat & file transfer session.
 */
async function runInteractiveClient() {
  let rl = null;

  const session = await connectAndHandshake({
    onSecureMessage: (msg, envelope) => {
      if (rl) process.stdout.write('\n');
      if (msg.kind === 'chat_ack') {
        console.log(`[CLIENT] [CHAT <-] Розшифрована відповідь сервера (IV=${envelope.iv}):`);
        console.log(`          ${msg.text}`);
      } else if (msg.kind === 'file_ack') {
        const status = msg.integrityVerified
          ? 'ЦІЛІСНІСТЬ ПІДТВЕРДЖЕНО (SHA-256 збігається)'
          : 'УВАГА: SHA-256 не перевірено або не збігається';
        console.log(`[CLIENT] [FILE <-] Підтвердження отримання файлу (IV=${envelope.iv}):`);
        console.log(`          Збережено на сервері як: ${msg.savedAs} (${msg.sizeBytes} байт)`);
        console.log(`          SHA-256 сервера:         ${msg.sha256}`);
        console.log(`          Перевірка:               ${status}`);
      } else {
        console.log('[CLIENT] [SECURE <-] Отримано пакет:', msg);
      }
      if (rl) rl.prompt(true);
    },
    onError: (err) => {
      console.error(`\n[CLIENT] [ПОМИЛКА] ${err.message}`);
      if (rl) rl.prompt(true);
    },
    onClose: () => {
      console.log('\n[CLIENT] З\'єднання із сервером завершено.');
      if (rl) rl.close();
      process.exit(0);
    },
  });

  console.log('Доступні команди захищеного каналу:');
  console.log('  <текст>             — надіслати зашифроване повідомлення чату');
  console.log('  /sendfile <шлях>    — зашифрувати й надіслати текстовий файл (напр. /sendfile sample_message.txt)');
  console.log('  /info               — показати ключі сеансу та дані сертифіката');
  console.log('  /exit               — завершити сеанс\n');

  rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    prompt: 'secure-chat> ',
  });

  rl.prompt();

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      rl.prompt();
      return;
    }

    if (trimmed === '/exit') {
      await session.close();
      rl.close();
      return;
    }

    if (trimmed === '/info') {
      console.log('--- Параметри активної TLS-сесії ---');
      console.log(`  clientRandom: ${session.clientRandom}`);
      console.log(`  serverRandom: ${session.serverRandom}`);
      console.log(`  premaster:    ${session.premaster}`);
      console.log(`  sessionKey:   ${session.sessionKey.toString('hex')}`);
      console.log(`  Cert Subject: ${session.serverCertDetails.subject}`);
      console.log(`  Cert Serial:  ${session.serverCertDetails.serialNumber}`);
      console.log('------------------------------------');
      rl.prompt();
      return;
    }

    if (trimmed.startsWith('/sendfile')) {
      const arg = trimmed.slice('/sendfile'.length).trim();
      try {
        sendFile(session, arg);
      } catch (err) {
        console.error(`[CLIENT] Помилка відправки файлу: ${err.message}`);
      }
      rl.prompt();
      return;
    }

    sendChat(session, trimmed);
    rl.prompt();
  });

  rl.on('SIGINT', async () => {
    await session.close();
    rl.close();
  });
}

if (require.main === module) {
  runInteractiveClient().catch((err) => {
    console.error(`[CLIENT] Критична помилка: ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  connectAndHandshake,
  sendChat,
  sendFile,
};

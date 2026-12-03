'use strict';

const crypto = require('node:crypto');

const READY_MESSAGE = 'готовий';
const HKDF_INFO = Buffer.from('rgr-tls-handshake-session-key-v1', 'utf8');

/**
 * Generates cryptographically strong random bytes encoded as lowercase hex.
 * @param {number} [bytes=32]
 * @returns {string}
 */
function generateRandomBytesHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Encrypts the premaster secret with the server's RSA public key using RSA-OAEP (SHA-256).
 * @param {string} premasterHex
 * @param {string} serverPublicKeyPem
 * @returns {string} Base64-encoded ciphertext.
 */
function encryptPremaster(premasterHex, serverPublicKeyPem) {
  if (!premasterHex || typeof premasterHex !== 'string') {
    throw new Error('premasterHex must be a non-empty hex string');
  }
  const encrypted = crypto.publicEncrypt(
    {
      key: serverPublicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    Buffer.from(premasterHex, 'hex')
  );
  return encrypted.toString('base64');
}

/**
 * Decrypts the RSA-OAEP (SHA-256) encrypted premaster secret using the server's RSA private key.
 * @param {string} encryptedBase64
 * @param {string} serverPrivateKeyPem
 * @returns {string} Hex-encoded premaster secret.
 */
function decryptPremaster(encryptedBase64, serverPrivateKeyPem) {
  if (!encryptedBase64 || typeof encryptedBase64 !== 'string') {
    throw new Error('encryptedBase64 must be a non-empty base64 string');
  }
  const decrypted = crypto.privateDecrypt(
    {
      key: serverPrivateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    Buffer.from(encryptedBase64, 'base64')
  );
  return decrypted.toString('hex');
}

/**
 * Derives a 256-bit symmetric session key from clientRandom, serverRandom, and premaster
 * using HKDF-SHA256.
 * @param {string} clientRandomHex
 * @param {string} serverRandomHex
 * @param {string} premasterHex
 * @returns {Buffer} 32-byte AES-256 session key.
 */
function deriveSessionKey(clientRandomHex, serverRandomHex, premasterHex) {
  const clientBuf = Buffer.from(clientRandomHex, 'hex');
  const serverBuf = Buffer.from(serverRandomHex, 'hex');
  const premasterBuf = Buffer.from(premasterHex, 'hex');

  if (clientBuf.length === 0 || serverBuf.length === 0 || premasterBuf.length === 0) {
    throw new Error('clientRandom, serverRandom, and premaster must be non-empty hex strings');
  }

  const salt = Buffer.concat([clientBuf, serverBuf]);
  const derived = crypto.hkdfSync('sha256', premasterBuf, salt, HKDF_INFO, 32);
  return Buffer.from(derived);
}

/**
 * Encrypts plaintext using AES-256-GCM with a fresh 96-bit random IV and optional AAD.
 * @param {Buffer} sessionKey
 * @param {string | Buffer} plaintext
 * @param {string | Buffer} [aad='']
 * @returns {{ iv: string, authTag: string, ciphertext: string }} Base64-encoded fields.
 */
function encryptAesGcm(sessionKey, plaintext, aad = '') {
  if (!Buffer.isBuffer(sessionKey) || sessionKey.length !== 32) {
    throw new Error('sessionKey must be a 32-byte Buffer');
  }

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv);

  if (aad !== undefined && aad !== null && aad !== '') {
    const aadBuf = Buffer.isBuffer(aad) ? aad : Buffer.from(String(aad), 'utf8');
    cipher.setAAD(aadBuf);
  }

  const plaintextBuf = Buffer.isBuffer(plaintext)
    ? plaintext
    : Buffer.from(String(plaintext), 'utf8');

  const ciphertextBuf = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertextBuf.toString('base64'),
  };
}

/**
 * Decrypts and authenticates an AES-256-GCM envelope.
 * @param {Buffer} sessionKey
 * @param {{ iv: string, authTag: string, ciphertext: string }} encrypted
 * @param {string | Buffer} [aad='']
 * @returns {Buffer} Decrypted plaintext buffer.
 */
function decryptAesGcm(sessionKey, encrypted, aad = '') {
  if (!Buffer.isBuffer(sessionKey) || sessionKey.length !== 32) {
    throw new Error('sessionKey must be a 32-byte Buffer');
  }
  if (
    !encrypted ||
    typeof encrypted.iv !== 'string' ||
    typeof encrypted.authTag !== 'string' ||
    typeof encrypted.ciphertext !== 'string'
  ) {
    throw new Error('Invalid AES-GCM envelope');
  }

  const iv = Buffer.from(encrypted.iv, 'base64');
  const authTag = Buffer.from(encrypted.authTag, 'base64');
  const ciphertext = Buffer.from(encrypted.ciphertext, 'base64');

  if (iv.length !== 12) {
    throw new Error(`Invalid AES-GCM IV length: expected 12 bytes, got ${iv.length}`);
  }
  if (authTag.length !== 16) {
    throw new Error(`Invalid AES-GCM authTag length: expected 16 bytes, got ${authTag.length}`);
  }

  const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey, iv);
  if (aad !== undefined && aad !== null && aad !== '') {
    const aadBuf = Buffer.isBuffer(aad) ? aad : Buffer.from(String(aad), 'utf8');
    decipher.setAAD(aadBuf);
  }
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Encrypts a JSON-serializable object with AES-256-GCM.
 * @param {Buffer} sessionKey
 * @param {object} obj
 * @param {string | Buffer} [aad='']
 * @returns {{ iv: string, authTag: string, ciphertext: string }}
 */
function encryptJson(sessionKey, obj, aad = '') {
  return encryptAesGcm(sessionKey, JSON.stringify(obj), aad);
}

/**
 * Decrypts and parses a JSON payload encrypted with AES-256-GCM.
 * @param {Buffer} sessionKey
 * @param {{ iv: string, authTag: string, ciphertext: string }} encrypted
 * @param {string | Buffer} [aad='']
 * @returns {any}
 */
function decryptJson(sessionKey, encrypted, aad = '') {
  const plaintextBuf = decryptAesGcm(sessionKey, encrypted, aad);
  return JSON.parse(plaintextBuf.toString('utf8'));
}

module.exports = {
  READY_MESSAGE,
  generateRandomBytesHex,
  encryptPremaster,
  decryptPremaster,
  deriveSessionKey,
  encryptAesGcm,
  decryptAesGcm,
  encryptJson,
  decryptJson,
};

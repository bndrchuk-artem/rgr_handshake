'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const forge = require('node-forge');

/**
 * Generates a positive 16-byte hexadecimal serial number safe for ASN.1 INTEGER encoding.
 * @returns {string} Uppercase hexadecimal serial number.
 */
function generateSerialNumber() {
  const buf = crypto.randomBytes(16);
  buf[0] = (buf[0] & 0x7f) || 0x01;
  return buf.toString('hex').toUpperCase();
}

/**
 * Normalizes a hexadecimal serial number for consistent comparison across libraries.
 * @param {string} serial
 * @returns {string}
 */
function normalizeSerial(serial) {
  return String(serial || '')
    .replace(/[^0-9a-fA-F]/g, '')
    .replace(/^0+/, '')
    .toUpperCase() || '0';
}

/**
 * Generates a 2048-bit RSA key pair in PEM format (SPKI public, PKCS#8 private).
 * @returns {{ publicKeyPem: string, privateKeyPem: string }}
 */
function generateRsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Computes validity start/end Date objects from a day count.
 * @param {number} validDays
 * @returns {{ notBefore: Date, notAfter: Date }}
 */
function createValidityWindow(validDays) {
  const notBefore = new Date(Date.now() - 60 * 1000);
  const notAfter = new Date(notBefore.getTime() + validDays * 24 * 60 * 60 * 1000);
  return { notBefore, notAfter };
}

/**
 * Creates a self-signed X.509v3 Root CA certificate signed with SHA-256.
 * @param {object} opts
 * @param {string} opts.privateKeyPem
 * @param {string} opts.publicKeyPem
 * @param {string} [opts.commonName]
 * @param {string} [opts.org]
 * @param {number} [opts.validDays]
 * @returns {{ certPem: string, serialNumber: string, validFrom: string, validTo: string, fingerprint256: string }}
 */
function createRootCaCert({
  privateKeyPem,
  publicKeyPem,
  commonName = 'KPI RGR Root CA',
  org = 'KPI FICT IM-33',
  validDays = 365,
}) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.publicKeyFromPem(publicKeyPem);
  cert.serialNumber = generateSerialNumber();

  const { notBefore, notAfter } = createValidityWindow(validDays);
  cert.validity.notBefore = notBefore;
  cert.validity.notAfter = notAfter;

  const attrs = [
    { name: 'commonName', value: commonName },
    { name: 'organizationName', value: org },
    { name: 'countryName', value: 'UA' },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);

  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    {
      name: 'keyUsage',
      keyCertSign: true,
      cRLSign: true,
      digitalSignature: true,
      critical: true,
    },
    { name: 'subjectKeyIdentifier' },
  ]);

  const caPrivateKey = forge.pki.privateKeyFromPem(privateKeyPem);
  cert.sign(caPrivateKey, forge.md.sha256.create());

  const certPem = forge.pki.certificateToPem(cert);
  const x509 = new crypto.X509Certificate(certPem);

  return {
    certPem,
    serialNumber: normalizeSerial(x509.serialNumber),
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    fingerprint256: x509.fingerprint256,
  };
}

/**
 * Creates a PKCS#10 Certificate Signing Request (CSR) signed with SHA-256.
 * @param {object} opts
 * @param {string} opts.privateKeyPem
 * @param {string} opts.publicKeyPem
 * @param {string} [opts.commonName]
 * @param {string} [opts.org]
 * @returns {string} CSR in PEM format.
 */
function createCsr({
  privateKeyPem,
  publicKeyPem,
  commonName = 'localhost',
  org = 'KPI RGR TLS Server',
}) {
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = forge.pki.publicKeyFromPem(publicKeyPem);
  csr.setSubject([
    { name: 'commonName', value: commonName },
    { name: 'organizationName', value: org },
    { name: 'countryName', value: 'UA' },
  ]);

  const privateKey = forge.pki.privateKeyFromPem(privateKeyPem);
  csr.sign(privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}

/**
 * Verifies a PKCS#10 CSR and signs an X.509v3 end-entity server certificate using the Root CA.
 * @param {object} opts
 * @param {string} opts.csrPem
 * @param {string} opts.caCertPem
 * @param {string} opts.caPrivateKeyPem
 * @param {number} [opts.validDays]
 * @param {string[]} [opts.sanDns]
 * @param {string[]} [opts.sanIps]
 * @returns {{ certPem: string, serialNumber: string, subject: string, validFrom: string, validTo: string, fingerprint256: string }}
 */
function signCsr({
  csrPem,
  caCertPem,
  caPrivateKeyPem,
  validDays = 90,
  sanDns = ['localhost'],
  sanIps = ['127.0.0.1'],
}) {
  const csr = forge.pki.certificationRequestFromPem(csrPem);
  if (!csr.verify()) {
    throw new Error('CSR signature verification failed');
  }

  const caCert = forge.pki.certificateFromPem(caCertPem);
  const caPrivateKey = forge.pki.privateKeyFromPem(caPrivateKeyPem);

  const cert = forge.pki.createCertificate();
  cert.publicKey = csr.publicKey;
  cert.serialNumber = generateSerialNumber();

  const { notBefore, notAfter } = createValidityWindow(validDays);
  cert.validity.notBefore = notBefore;
  cert.validity.notAfter = notAfter;

  cert.setSubject(csr.subject.attributes);
  cert.setIssuer(caCert.subject.attributes);

  const altNames = [
    ...sanDns.map((value) => ({ type: 2, value })),
    ...sanIps.map((ip) => ({ type: 7, ip })),
  ];

  cert.setExtensions([
    { name: 'basicConstraints', cA: false, critical: true },
    {
      name: 'keyUsage',
      digitalSignature: true,
      keyEncipherment: true,
      critical: true,
    },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames },
    { name: 'subjectKeyIdentifier' },
    {
      name: 'authorityKeyIdentifier',
      keyIdentifier: caCert.generateSubjectKeyIdentifier().getBytes(),
    },
  ]);

  cert.sign(caPrivateKey, forge.md.sha256.create());

  const certPem = forge.pki.certificateToPem(cert);
  const x509 = new crypto.X509Certificate(certPem);

  return {
    certPem,
    serialNumber: normalizeSerial(x509.serialNumber),
    subject: x509.subject,
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    fingerprint256: x509.fingerprint256,
  };
}

/**
 * Verifies an X.509 certificate against a Root CA certificate and optional expected host/IP.
 * @param {object} opts
 * @param {string} opts.certPem
 * @param {string} opts.caCertPem
 * @param {string} [opts.expectedHost]
 * @returns {{
 *   valid: boolean,
 *   checks: { signature: boolean, issuedByCa: boolean, withinValidityPeriod: boolean, hostMatch: boolean },
 *   details: { subject: string, issuer: string, serialNumber: string, validFrom: string, validTo: string, fingerprint256: string },
 *   reason: string | null
 * }}
 */
function verifyX509Certificate({ certPem, caCertPem, expectedHost }) {
  const cert = new crypto.X509Certificate(certPem);
  const caCert = new crypto.X509Certificate(caCertPem);

  const signature = cert.verify(caCert.publicKey);
  const issuedByCa = cert.checkIssued(caCert);

  const now = Date.now();
  const validFromMs = Date.parse(cert.validFrom);
  const validToMs = Date.parse(cert.validTo);
  const withinValidityPeriod = now >= validFromMs && now <= validToMs;

  let hostMatch = true;
  if (expectedHost) {
    if (net.isIP(expectedHost)) {
      hostMatch = Boolean(cert.checkIP(expectedHost));
    } else {
      hostMatch = Boolean(cert.checkHost(expectedHost));
    }
  }

  const valid = signature && issuedByCa && withinValidityPeriod && hostMatch;

  const failedReasons = [];
  if (!signature) failedReasons.push('invalid CA cryptographic signature');
  if (!issuedByCa) failedReasons.push('issuer DN does not match CA');
  if (!withinValidityPeriod) failedReasons.push('certificate is expired or not yet valid');
  if (!hostMatch) failedReasons.push(`host "${expectedHost}" does not match certificate SAN/CN`);

  return {
    valid,
    checks: {
      signature,
      issuedByCa,
      withinValidityPeriod,
      hostMatch,
    },
    details: {
      subject: cert.subject,
      issuer: cert.issuer,
      serialNumber: normalizeSerial(cert.serialNumber),
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      fingerprint256: cert.fingerprint256,
    },
    reason: failedReasons.length ? failedReasons.join('; ') : null,
  };
}

module.exports = {
  generateSerialNumber,
  normalizeSerial,
  generateRsaKeyPair,
  createRootCaCert,
  createCsr,
  signCsr,
  verifyX509Certificate,
};

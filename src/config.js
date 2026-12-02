// The checker's settings, the one place each is kept.
//
// REPO_URL: the address of the public repository of this checker (empty until it exists). The
// hosted page links to it, and receipts name it.
//
// LOG_KEYS: CertVerify's public keys for signed log summaries. A retired key only gets a
// `validTo`; keys are never removed, so summaries signed with them keep their meaning.
//   keyId     first 8 hex characters of the SHA-256 of the raw public key
//   publicKey base64 of the raw 32-byte Ed25519 public key
//   validFrom ISO time from which the key may sign
//   validTo   ISO time from which it may no longer sign, or null

/** @type {string} */
export const REPO_URL = 'https://github.com/dcreus-eng/certverify-checker';

/** @type {Array<{ keyId: string, publicKey: string, validFrom: string, validTo: string | null }>} */
export const LOG_KEYS = [
  { keyId: '727c4c50', publicKey: 'qtVutp7M/FWAaZ2vvdQDxZVfwL+vSxR0vq05AnqfRwE=', validFrom: '2026-12-02T11:44:52.200Z', validTo: null },
];

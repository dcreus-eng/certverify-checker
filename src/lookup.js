// Finds the proof receipt for a PDF by its fingerprint, for a check without a receipt.
//
// What it sends, and to whom: only SHA-256 fingerprints (64 hex characters), never the file, to
// `<apiBase>/api/log/receipt?hash=`. apiBase is CertVerify's address (CERTVERIFY_API in config.js)
// in the offline file and on the command line, or the page's own site on the hosted page. It asks
// first for the whole file, then for its earlier revisions (a PDF signed or annotated after it
// was issued holds the registered original as a prefix), longest first, so the most recent
// registered revision wins. The receipt it gets back is checked by verify() like any other.

import { verifyEarlierRevisionHashes } from './verify.js';
import { bytesToHex } from './sha256.js';

/** At most this many fingerprints are asked for: the whole file and the 10 longest prefixes. */
const LOOKUP_MAX_CANDIDATES = 11;

/** The fingerprints to ask for, in order: the whole file, then its earlier revisions, longest first. */
function lookupCandidates(pdfBytes, sha256) {
  const whole = bytesToHex(sha256(pdfBytes));
  const prefixes = [...verifyEarlierRevisionHashes(pdfBytes, sha256)].reverse();
  return [...new Set([whole, ...prefixes])].slice(0, LOOKUP_MAX_CANDIDATES);
}

/** The `error` (and `code`) of a 404 answer, or null when its body is not JSON. */
async function lookupErrorBody(res) {
  try {
    const body = JSON.parse(await res.text());
    return body !== null && typeof body === 'object' ? body : null;
  } catch {
    return null;
  }
}

/**
 * Finds the proof receipt for a PDF by its fingerprint. Never throws.
 * @param {Uint8Array} pdfBytes
 * @param {{ sha256: (b: Uint8Array) => Uint8Array, apiBase: string, fetchFn: typeof fetch }} options
 * @returns {Promise<{ kind: 'found', text: string, hash: string }
 *   | { kind: 'not_in_log_yet', code: string | null }
 *   | { kind: 'not_registered' }
 *   | { kind: 'unreachable', reason: string }>}
 */
export async function fetchReceiptForPdf(pdfBytes, options) {
  let firstReason = null;
  try {
    // Called as a plain function: a browser's fetch called as a method of another object throws.
    const fetchFn = options.fetchFn;
    const apiBase = options.apiBase;
    for (const hash of lookupCandidates(pdfBytes, options.sha256)) {
      let res;
      try {
        res = await fetchFn(`${apiBase}/api/log/receipt?hash=${hash}`);
      } catch {
        if (firstReason === null) firstReason = 'network error';
        continue;
      }
      if (res.status === 200) {
        try {
          const text = await res.text();
          return { kind: 'found', text, hash };
        } catch {
          if (firstReason === null) firstReason = 'network error';
          continue;
        }
      }
      if (res.status === 404) {
        const body = await lookupErrorBody(res);
        if (body && body.error === 'not_in_log_yet') {
          return { kind: 'not_in_log_yet', code: typeof body.code === 'string' ? body.code : null };
        }
        if (body && body.error === 'not_registered') continue;
      }
      if (firstReason === null) firstReason = `HTTP ${res.status}`;
    }
  } catch {
    if (firstReason === null) firstReason = 'network error';
  }
  return firstReason !== null ? { kind: 'unreachable', reason: firstReason } : { kind: 'not_registered' };
}

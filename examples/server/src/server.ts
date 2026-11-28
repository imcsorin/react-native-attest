// Example server for react-native-attest. Plain Node.js, no dependencies.
//
//   GET  /challenge         → { challenge }      for getChallenge
//   POST /attest { attestation }                 for sendAttestation
//   POST /verify  any body, Attest-Token header  a request made with getToken()
//
// /attest and /verify answer { ok, platform, type, checks, attestAgain? }:
// status 200 when every check passed, 403 when one failed. The platform checks
// are in ios.ts and android.ts. Challenges and keys are kept in memory here;
// in your server, keep them in your database.
//
// Run it with `yarn server start` from the repo root.

import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage } from 'node:http';
import {
  fetchRevokedSerials,
  verifyAndroidAssertion,
  verifyAndroidAttestation,
  type AndroidConfig,
} from './android.ts';
import {
  verifyIosAssertion,
  verifyIosAttestation,
  type IosConfig,
} from './ios.ts';
import { type Check } from './parse.ts';

const PORT = Number(process.env.PORT ?? 3000);

const ios: IosConfig = {
  appId: process.env.IOS_APP_ID ?? '',
  environment:
    process.env.IOS_ENVIRONMENT === 'production' ? 'production' : 'development',
};

const android: AndroidConfig = {
  packageName: process.env.ANDROID_PACKAGE ?? 'attest.example',
  // Defaults to React Native's debug keystore, which signs the example app.
  signatureDigests: (
    process.env.ANDROID_SIGNATURE_DIGESTS ??
    'FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C'
  ).split(','),
  revokedSerials: undefined, // Filled in at startup.
};

type Verdict = {
  ok: boolean;
  platform: string;
  type: string;
  checks: Check[];
  /** The server doesn't know this key. The app should call reset(). */
  attestAgain?: boolean;
};

// --- Challenges --------------------------------------------------------------

// Challenge → when it expires.
const challenges = new Map<string, number>();

/** Apple asks for at least 16 random bytes. This uses 32. */
function issueChallenge(): string {
  const now = Date.now();
  for (const [c, expires] of challenges)
    if (expires < now) challenges.delete(c);
  const challenge = randomBytes(32).toString('base64url');
  challenges.set(challenge, now + 5 * 60_000);
  return challenge;
}

/** True once per challenge issued here in the last 5 minutes. */
function consumeChallenge(challenge: string | undefined): Check {
  const expires =
    challenge === undefined ? undefined : challenges.get(challenge);
  if (challenge !== undefined) challenges.delete(challenge);
  return {
    name: 'Challenge was issued here and not used before',
    ok: expires !== undefined && Date.now() <= expires,
  };
}

// --- Keys --------------------------------------------------------------------

type StoredKey = { platform: string; publicKey: string; counter: number };
const keys = new Map<string, StoredKey>(); // By key ID.

/**
 * Apple: make sure a key isn't already tied to another user. A stored key
 * passes again only if it's the same iOS key and has never signed an
 * assertion: the library attests the same key again when your answer to its
 * attestation didn't reach the app. (Android makes a new key every time.)
 */
function canStore(keyId: string, platform: string, publicKey: string) {
  const key = keys.get(keyId);
  return (
    !key ||
    (platform === 'ios' && key.counter === 0 && key.publicKey === publicKey)
  );
}

// --- Verifying ---------------------------------------------------------------

/**
 * Checks a token. `body` is the raw request body for an assertion, and
 * undefined for an attestation.
 */
function verify(token: string, body: string | undefined): Verdict {
  const checks: Check[] = [];
  let platform = 'unknown';
  let type = 'unknown';
  let attestAgain = false;
  try {
    // Every token is base64 JSON: { platform, type, keyId, ...its own fields }.
    const t = JSON.parse(Buffer.from(token, 'base64').toString('utf8'));
    platform = String(t.platform);
    type = String(t.type);
    if (platform !== 'ios' && platform !== 'android') {
      throw new Error(`unknown platform ${platform}`);
    }
    if (typeof t.keyId !== 'string') throw new Error('no key ID');
    if (typeof t.challenge !== 'string') throw new Error('no challenge');
    // Use the challenge up first, so it can't be tried again even if a check
    // fails.
    checks.push(consumeChallenge(t.challenge));

    if (type === 'attestation' && body === undefined) {
      // The app signed the challenge itself.
      const result =
        platform === 'ios'
          ? verifyIosAttestation(t, t.challenge, ios)
          : verifyAndroidAttestation(t, t.challenge, android);
      checks.push(...result.checks);
      if (checks.every((c) => c.ok)) {
        const ok = canStore(t.keyId, platform, result.publicKey);
        checks.push({ name: 'Key is new, or was never used', ok });
        if (ok) {
          keys.set(t.keyId, {
            platform,
            publicKey: result.publicKey,
            counter: 0,
          });
        }
      }
    } else if (type === 'assertion' && body !== undefined) {
      // The app signed the challenge, a newline, then the exact body it sent,
      // so the token can't be moved to another request (Apple's step 6).
      const signed = `${t.challenge}\n${body}`;
      const key = keys.get(t.keyId);
      if (!key || key.platform !== platform) {
        // E.g. a key this server lost. Tell the app, so it makes a new one.
        checks.push({ name: 'Key was attested here', ok: false });
        attestAgain = true;
      } else if (platform === 'ios') {
        const result = verifyIosAssertion(t, signed, key, ios);
        checks.push(...result.checks);
        // Store the new counter only from an assertion that passed.
        if (checks.every((c) => c.ok)) key.counter = result.counter;
      } else {
        checks.push(...verifyAndroidAssertion(t, signed, key).checks);
      }
    } else {
      throw new Error(`unexpected type ${type}`);
    }
  } catch (e) {
    checks.push({
      name: `Token is well-formed (${(e as Error).message})`,
      ok: false,
    });
  }
  const ok = checks.every((c) => c.ok);
  return { ok, platform, type, checks, ...(attestAgain && { attestAgain }) };
}

// --- HTTP --------------------------------------------------------------------

const server = createServer(async (req, res) => {
  const send = (status: number, body: unknown) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  try {
    if (req.method === 'GET' && req.url === '/challenge') {
      send(200, { challenge: issueChallenge() });
    } else if (req.method === 'POST' && req.url === '/attest') {
      const { attestation } = JSON.parse(await readBody(req));
      if (typeof attestation !== 'string') {
        return send(400, { error: 'Expected JSON { attestation }' });
      }
      const verdict = verify(attestation, undefined);
      log(verdict);
      send(verdict.ok ? 200 : 403, verdict);
    } else if (req.method === 'POST' && req.url === '/verify') {
      // A protected request. Read the body as raw text: the token covers
      // these exact bytes, so check it before parsing anything.
      const body = await readBody(req);
      const token = req.headers['attest-token'];
      if (typeof token !== 'string' || token === '') {
        // In your server, a request without a token still goes ahead, with
        // fewer features or a closer look. The example just says so.
        return send(403, {
          ok: false,
          platform: 'unknown',
          type: 'none',
          checks: [{ name: 'Request has a token', ok: false }],
        });
      }
      const verdict = verify(token, body);
      log(verdict);
      // Only now act on the request in `body`. The example has none.
      send(verdict.ok ? 200 : 403, verdict);
    } else {
      send(404, { error: 'Not found' });
    }
  } catch (e) {
    send(400, { error: (e as Error).message });
  }
});

async function readBody(req: IncomingMessage): Promise<string> {
  // Decoded as UTF-8 at the end, so a character split across chunks survives.
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of req) {
    chunks.push(chunk);
    length += chunk.length;
    if (length > 256 * 1024) throw new Error('Body too large');
  }
  return Buffer.concat(chunks).toString('utf8');
}

function log(verdict: Verdict): void {
  const label = verdict.ok
    ? '\x1b[32mVERIFIED\x1b[0m'
    : '\x1b[31mREJECTED\x1b[0m';
  console.log(`${verdict.platform} ${verdict.type} ${label}`);
  for (const { name, ok } of verdict.checks) {
    console.log(`  ${ok ? '\x1b[32m✔' : '\x1b[31m✘'}\x1b[0m ${name}`);
  }
}

/** Google's revocation list, fetched again when its max-age runs out. */
async function refreshRevocationList(): Promise<void> {
  let next = 5 * 60_000; // After a failure.
  try {
    const list = await fetchRevokedSerials();
    android.revokedSerials = list.serials;
    next = list.maxAgeMs;
  } catch (e) {
    console.warn(
      `Could not fetch Google's revocation list: ${(e as Error).message}`
    );
  }
  setTimeout(refreshRevocationList, Math.max(next, 60_000)).unref();
}

await refreshRevocationList();
server.listen(PORT, () => {
  console.log(`react-native-attest example server on http://localhost:${PORT}`);
  console.log(
    `  iOS app ID:      ${ios.appId || 'not set (IOS_APP_ID)'} (${ios.environment})`
  );
  console.log(`  Android package: ${android.packageName}`);
});

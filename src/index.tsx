// The JavaScript API, shared by both platforms. The native modules
// (ios/ReactNativeAttest.mm, android/.../ReactNativeAttestModule.kt) list the
// platform docs they follow. This layer applies the rules common to both:
//
// [1] Apple, Establishing your app's integrity: check support first;
//     challenges of at least 16 bytes; attest once, then use assertions.
//     https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
// [2] Apple, attestKey(_:clientDataHash:completionHandler:): discard a key
//     your server fails to verify.
//     https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)
// [3] Apple, Preparing to use the App Attest service: attestation is rate
//     limited, so "have a mechanism to pull back on requests".
//     https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service
// [4] Android, KeyStoreException.RETRY_WITH_EXPONENTIAL_BACKOFF: retry with a
//     delay that doubles each time.
//     https://developer.android.com/reference/android/security/KeyStoreException
//
// Our choice: three calls. configure() attests in the background when this
// install has no key yet, getToken() signs a request, and reset() starts over
// when your server doesn't know the key. A key the device lost (e.g. after a
// restore from backup) is replaced without reset(). Nothing throws at runtime: an app
// does the same thing whatever went wrong (sends the request without a
// token), so the reasons stay inside the library. In development, a console
// warning says what went wrong. Only mistakes in the calling code throw.

import NativeAttest from './NativeReactNativeAttest';

/** How the library talks to your server. Passed to {@link configure}. */
export type AttestConfig = {
  /**
   * Gets a new challenge from your server: a random string of at least 16
   * bytes (32 random bytes as base64url is a good choice) that your server
   * accepts only once.
   *
   * Called before each attestation and on every {@link getToken} call. If it
   * throws, there's no token this time.
   */
  getChallenge: () => Promise<string>;
  /**
   * Sends a new key's attestation to your server, which checks the key
   * is genuine and stores it. Your server needs that stored key to check
   * every {@link getToken} token. The attestation isn't a request token: it's
   * sent once per key, never with your requests.
   *
   * You don't call it yourself: the library calls it whenever this install
   * needs a new key (on first launch, after the device lost its key, after
   * {@link reset}, or when retrying a failed attempt).
   *
   * Resolve `true` if your server accepted the key, `false` if it rejected
   * it. Throw if your server couldn't be reached, rather than returning
   * `false`: `false` throws the key away, while a throw lets the library try
   * again later.
   */
  sendAttestation: (attestation: string) => Promise<boolean>;
};

/** Thrown only for mistakes in the calling code. */
export type AttestError = Error & { code: 'INVALID_ARGUMENT' };

// [1] asks for at least 16 bytes, so challenges can't be guessed (Android's
// attestation docs say the same). Only the length can be checked here; the
// server must make them random.
const MIN_CHALLENGE_BYTES = 16;

let config: AttestConfig | undefined;

// Set once the device is known not to attest: it never will while the app
// runs, so later calls skip it without asking your server for a challenge.
let unsupported = false;

// Whether a key your server accepted is stored. Read from native code once,
// then kept up to date here.
let hasKey: boolean | undefined;

// The running attestation. Every caller joins it, so there's never a second
// challenge or a second key.
let attempt: Promise<boolean> | undefined;

// After an attestation fails, the library waits before trying again: Apple
// asks apps to pull back [3], Android's Keystore asks for a doubling delay
// [4], and each retry can make a new key. Our choice of numbers: the wait
// doubles after each failure, from 1 minute up to 4 hours, plus up to half
// again at random, so devices that failed together don't all retry together.
// Firebase App Check uses the same cap and jitter, but starts at 1 second and
// backs off only on its own server's errors; this starts higher because every
// failure here may have reached Apple or Google. Kept in memory only.
const FIRST_RETRY_MS = 60_000;
const MAX_RETRY_MS = 4 * 60 * 60_000;
const MAX_JITTER = 0.5;
let failures = 0;
let failedAt = 0;
let retryDelay = 0;

/**
 * Sets up the library. Call it once when your app starts, for example in
 * `index.js`, before any {@link getToken} call.
 *
 * It returns straight away and never blocks your app. In the background, if
 * this install has no key yet, it proves the app is real to your server:
 *
 * 1. Gets a challenge with `getChallenge`.
 * 2. Makes a key in the phone's secure hardware, and asks Apple (iOS) or the
 *    phone (Android) to vouch for it.
 * 3. Sends the result to your server with `sendAttestation`.
 *
 * This happens once per install. Later launches reuse the key and contact no
 * one. On a device that can't attest, such as the iOS Simulator or an Android
 * emulator, it does nothing. If it fails, it tries again later, waiting
 * longer after each failure (from 1 minute up to 4 hours).
 *
 * @throws An {@link AttestError} if `getChallenge` or `sendAttestation` isn't
 *   a function. Nothing else throws: problems show as a console warning in
 *   development.
 */
export function configure(options: AttestConfig): void {
  const { getChallenge, sendAttestation } = options ?? {};
  if (typeof getChallenge !== 'function') {
    throw invalidArgument('getChallenge must be a function');
  }
  if (typeof sendAttestation !== 'function') {
    throw invalidArgument('sendAttestation must be a function');
  }
  config = { getChallenge, sendAttestation };
  ensureKey();
}

/**
 * Makes a token for one request, to prove it comes from your app on a real
 * device. Send it with the request, for example in an `Attest-Token` header,
 * and have your server check it.
 *
 * Each call gets a new challenge with `getChallenge` and signs it, together
 * with `body`, using this install's key. So a token works only once, and only
 * for this body: nobody can copy it onto another request. If the key is
 * still being made, it waits for that first.
 *
 * ```ts
 * const body = JSON.stringify({ itemId });
 * const token = await getToken(body);
 * await fetch(url, {
 *   method: 'POST',
 *   body,
 *   headers: token ? { 'Attest-Token': token } : {},
 * });
 * ```
 *
 * @param body The exact request body you're sending, or nothing for a request
 *   without one. Make the string once and send that same string: if one
 *   character differs, your server rejects the token.
 * @returns The token, or `null` when there's none to send. Send the request
 *   without a token then. That happens on a device that can't attest (such as
 *   the iOS Simulator or an Android emulator), when `getChallenge` failed, or
 *   when making the key failed and is waiting to try again. In development, a
 *   console warning says which.
 * @throws An {@link AttestError} if called before {@link configure}, or if
 *   `body` isn't a string. Nothing else throws.
 */
export async function getToken(body = ''): Promise<string | null> {
  if (!config) throw invalidArgument('Call configure() first');
  if (typeof body !== 'string' || !isWellFormed(body)) {
    throw invalidArgument('body must be a well-formed string');
  }
  if (!(await ensureKey())) return null;
  const challenge = await fetchChallenge(config);
  if (challenge === null) return null;
  try {
    return await NativeAttest.generateAssertion(challenge, body);
  } catch (error) {
    const code = codeOf(error);
    if (code === 'UNSUPPORTED') {
      unsupported = true;
    } else if (code === 'NOT_ATTESTED') {
      // The key stopped working, e.g. after a restore from backup. Attest a
      // new one, so the next call has a token.
      hasKey = false;
      ensureKey();
    } else {
      warn('getToken() failed', error);
    }
    return null;
  }
}

/**
 * Throws away this install's key and makes a new one in the background, the
 * same way {@link configure} does on first launch.
 *
 * Call it only when your server says it doesn't know the key a token was
 * signed with, for example after your server lost its stored keys. Without
 * it, that install's tokens keep failing until the app is reinstalled. Most
 * apps never need it: the library already replaces a key the device lost.
 *
 * Don't call it:
 * - on sign-in or sign-out: the key belongs to the install, not the user;
 * - when `getToken()` returns `null`, or to retry after any other failure:
 *   the library retries by itself, and Apple limits how often apps attest.
 *
 * {@link getToken} never signs with the old key once this is called. Calls
 * made before the new key is ready return `null` or wait for it.
 *
 * @throws An {@link AttestError} if called before {@link configure}. Nothing
 *   else throws.
 */
export async function reset(): Promise<void> {
  if (!config) throw invalidArgument('Call configure() first');
  // Until the reset is done, getToken() has no key to sign with.
  hasKey = false;
  // Let a running attestation finish, so it can't store its key afterwards.
  while (attempt) await attempt;
  // Runs as the current attempt, so calls made meanwhile wait for it.
  attempt = NativeAttest.resetKey()
    .then(
      () => false,
      (error) => {
        warn('reset() failed', error);
        hasKey = undefined; // Read it from storage again.
        return false;
      }
    )
    .finally(() => {
      attempt = undefined;
    });
  await attempt;
  ensureKey();
}

/** Resolves whether there's a key to sign with, attesting one if needed. */
function ensureKey(): Promise<boolean> {
  if (unsupported) return Promise.resolve(false);
  if (hasKey) return Promise.resolve(true);
  if (attempt) return attempt;
  const running = attestIfNeeded().finally(() => {
    attempt = undefined;
  });
  attempt = running;
  return running;
}

async function attestIfNeeded(): Promise<boolean> {
  const options = config;
  try {
    if (unsupported || !options) return false;
    if (!(await NativeAttest.isSupported())) {
      unsupported = true;
      return false;
    }
    if (hasKey === undefined) {
      try {
        hasKey = await NativeAttest.hasKey();
      } catch (error) {
        // E.g. the iOS Keychain before the first unlock. Ask again next time.
        warn('Could not read the stored key', error);
        return false;
      }
      if (hasKey) return true;
    }
    const wait = retryWait();
    if (wait > 0) {
      warn(
        `Attestation failed recently. It tries again in ${secondsOf(wait)}.`
      );
      return false;
    }
    // Nothing up to here reached Apple or Google, so it doesn't start a wait.
    const challenge = await fetchChallenge(options);
    if (challenge === null) return false;
    try {
      await attestAndSend(challenge, options.sendAttestation);
    } catch (error) {
      if (codeOf(error) === 'UNSUPPORTED') {
        // A device that can't attest never will: nothing to wait for.
        unsupported = true;
        return false;
      }
      backOff();
      warn('Attestation failed', error);
      return false;
    }
    failures = 0;
    retryDelay = 0;
    hasKey = true;
    return true;
  } catch (error) {
    // Anything unexpected still resolves false, as documented.
    warn('Attestation failed', error);
    return false;
  }
}

async function attestAndSend(
  challenge: string,
  sendAttestation: AttestConfig['sendAttestation']
): Promise<void> {
  const { keyId, token } = await NativeAttest.attest(challenge);
  // The new key stays pending until the server answers: kept if accepted,
  // discarded if rejected [2].
  let accepted: boolean;
  try {
    accepted = await sendAttestation(token);
    if (typeof accepted !== 'boolean') {
      throw new Error('sendAttestation() must resolve to true or false');
    }
  } catch (error) {
    // The token didn't reach the server. On iOS the key stays pending, so the
    // next attempt reuses it. Best effort: the error to report is this one.
    await NativeAttest.finishAttestation(keyId, 'failed').catch(() => {});
    throw error;
  }
  await NativeAttest.finishAttestation(
    keyId,
    accepted ? 'accepted' : 'rejected'
  );
  if (!accepted) {
    throw new Error('Your server rejected the attestation');
  }
}

/** A new challenge from your server, or null (with a warning) if it failed. */
async function fetchChallenge(options: AttestConfig): Promise<string | null> {
  let challenge: unknown;
  try {
    challenge = await options.getChallenge();
  } catch (error) {
    warn('getChallenge() failed', error);
    return null;
  }
  if (
    typeof challenge !== 'string' ||
    !isWellFormed(challenge) ||
    utf8Length(challenge) < MIN_CHALLENGE_BYTES
  ) {
    warn(
      `getChallenge() must resolve to a string of at least ${MIN_CHALLENGE_BYTES} bytes`
    );
    return null;
  }
  return challenge;
}

function retryWait(): number {
  const now = Date.now();
  // A clock set back counts as waited, so it can't block attestation for longer.
  if (now < failedAt) return 0;
  return Math.max(0, failedAt + retryDelay - now);
}

function backOff(): void {
  failures += 1;
  failedAt = Date.now();
  const delay = FIRST_RETRY_MS * 2 ** (failures - 1);
  const jitter = 1 + Math.random() * MAX_JITTER;
  retryDelay = Math.min(delay * jitter, MAX_RETRY_MS);
}

// Our choice: refuse lone UTF-16 surrogates. They encode to different UTF-8
// bytes on iOS and Android, so what's signed wouldn't match the SHA-256 the
// server computes from the same string.
function isWellFormed(value: string): boolean {
  try {
    encodeURIComponent(value);
    return true;
  } catch {
    return false;
  }
}

/** UTF-8 length of a well-formed string: each %XX escape is one byte. */
function utf8Length(value: string): number {
  return encodeURIComponent(value).replace(/%[0-9A-F]{2}/g, '_').length;
}

function invalidArgument(message: string): AttestError {
  const error = new Error(message) as AttestError;
  error.code = 'INVALID_ARGUMENT';
  return error;
}

function codeOf(error: unknown): string | undefined {
  return (error as { code?: string } | null)?.code;
}

function secondsOf(ms: number): string {
  return `${Math.ceil(ms / 1000)} s`;
}

function warn(message: string, error?: unknown): void {
  if (!__DEV__) return;
  const code = codeOf(error);
  const detail =
    error === undefined
      ? ''
      : `: ${code ? `${code}: ` : ''}${(error as Error)?.message ?? error}`;
  console.warn(`[react-native-attest] ${message}${detail}`);
}

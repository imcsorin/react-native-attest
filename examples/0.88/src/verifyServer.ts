import { NativeModules } from 'react-native';

// Talks to the example server in examples/server.
const SERVER_PORT = 3000;

export type Check = { name: string; ok: boolean };
export type Verdict = {
  ok: boolean;
  platform: string;
  type: 'attestation' | 'assertion' | 'none' | 'unknown';
  checks: Check[];
  /** The server doesn't know this key; call reset(). */
  attestAgain?: boolean;
};

/**
 * The server runs on the same machine as Metro, so reuse the host the bundle
 * was loaded from: the Mac's LAN IP on a real iPhone, localhost on an Android
 * emulator (with `adb reverse tcp:3000 tcp:3000`).
 */
export function serverUrl(): string {
  const scriptURL: string | undefined =
    NativeModules.SourceCode?.getConstants?.().scriptURL;
  const host = scriptURL?.match(/^https?:\/\/([^/:]+)/)?.[1] ?? 'localhost';
  return `http://${host}:${SERVER_PORT}`;
}

export async function fetchChallenge(): Promise<string> {
  const body = await request('/challenge');
  if (typeof body?.challenge !== 'string')
    throw new Error('Server sent no challenge');
  return body.challenge;
}

/** Sends the attestation from the library. */
export async function postAttestation(attestation: string): Promise<Verdict> {
  return verdictOf(
    await request('/attest', {
      body: JSON.stringify({ attestation }),
      headers: { 'Content-Type': 'application/json' },
    })
  );
}

/** A protected request: the body, with the token in a header when there's one. */
export async function postRequest(
  body: string,
  token: string | null
): Promise<Verdict> {
  return verdictOf(
    await request('/verify', {
      body,
      headers: {
        'Content-Type': 'application/json',
        ...(token && { 'Attest-Token': token }),
      },
    })
  );
}

function verdictOf(answer: any): Verdict {
  if (!Array.isArray(answer?.checks)) {
    throw new Error(answer?.error ?? 'Server sent no verdict');
  }
  return answer as Verdict;
}

async function request(
  path: string,
  post?: { body: string; headers: Record<string, string> }
): Promise<any> {
  const url = serverUrl() + path;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(url, {
      method: post ? 'POST' : 'GET',
      ...post,
      signal: controller.signal,
    });
    // 403 still carries a verdict, so parse the body regardless of status.
    return await res.json();
  } catch (e: any) {
    throw new Error(`Could not reach ${url}: ${e?.message ?? e}`);
  } finally {
    clearTimeout(timeout);
  }
}

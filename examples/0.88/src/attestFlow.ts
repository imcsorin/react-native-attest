// The client side of attestation: the part to copy into your app. Replace the
// calls in verifyServer.ts with calls to your own server.
import { configure, getToken, reset } from '@imcsorin/react-native-attest';
import {
  fetchChallenge,
  postAttestation,
  postRequest,
  type Verdict,
} from './verifyServer';

/** Only for this example: lets the screen show the server's checks. */
let onAttestation: (verdict: Verdict) => void = () => {};
export function showAttestations(listener: (verdict: Verdict) => void) {
  onAttestation = listener;
}

// Once, when the app starts: this file is imported by App.tsx. If this install
// has no key yet, the library attests one in the background.
configure({
  getChallenge: fetchChallenge,
  sendAttestation: async (attestation) => {
    const verdict = await postAttestation(attestation); // Throws when offline.
    onAttestation(verdict);
    return verdict.ok; // false: the server rejected the key, so it's discarded.
  },
});

/** A protected request. */
export async function sendRequest(): Promise<{
  verdict: Verdict;
  hadToken: boolean;
}> {
  // Make the body once: the token covers these exact characters.
  const body = JSON.stringify({ action: 'verify' });
  // null on a device that can't attest. Send the request anyway.
  const token = await getToken(body);
  const verdict = await postRequest(body, token);
  // The only time to call reset(): the server doesn't know this key.
  if (verdict.attestAgain) reset();
  return { verdict, hadToken: token !== null };
}

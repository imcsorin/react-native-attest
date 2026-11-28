import { TurboModuleRegistry, type TurboModule } from 'react-native';

// Internal: only src/index.tsx calls this. One key per install.
export interface Spec extends TurboModule {
  isSupported(): Promise<boolean>;
  // Whether a key your server accepted is stored. Rejects when storage can't
  // be read (e.g. the iOS Keychain before the first unlock).
  hasKey(): Promise<boolean>;
  // The new key isn't used for assertions until finishAttestation() reports
  // 'accepted'. The token carries the challenge.
  attest(challenge: string): Promise<{ keyId: string; token: string }>;
  // 'failed' means the token didn't reach the server.
  finishAttestation(
    keyId: string,
    outcome: 'accepted' | 'rejected' | 'failed'
  ): Promise<void>;
  // Signs `challenge + "\n" + body`. The token carries the challenge.
  generateAssertion(challenge: string, body: string): Promise<string>;
  resetKey(): Promise<void>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('ReactNativeAttest');

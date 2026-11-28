# Google's key attestation test chains

Real attestation chains from Pixel and Sony phones, with Google's own decoding of each chain (`.json`). They come from the `testdata` folder of [android/keyattestation](https://github.com/android/keyattestation/tree/c391708adccdeff0ac12f51e81cebfe5de42a017/testdata), Google's reference verifier, at commit `c391708`. Only the EC chains are copied, because the library only makes EC keys. The files are unchanged and licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).

`test/verify.test.ts` checks that the example server accepts and rejects the same chains as Google's verifier.

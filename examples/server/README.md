# Example server

A small server that verifies `react-native-attest` tokens, to show what your own server needs to do. Plain Node.js (22.18+), no dependencies.

```sh
yarn server start   # from the repo root
yarn server test
```

## Endpoints

| Endpoint | Body | Answer |
| --- | --- | --- |
| `GET /challenge` | | `{ challenge }`: 32 random bytes, single use, valid for 5 minutes. The app's `getChallenge`. |
| `POST /attest` | `{ attestation }` | `{ ok, platform, type, checks }`, status 200 if every check passed, 403 if not. The app's `sendAttestation`. |
| `POST /verify` | Any body, with the token from `getToken(body)` in an `Attest-Token` header | Same, plus `attestAgain: true` when the key is unknown. Stands in for one of your protected endpoints. |

An attestation that passes stores the key. An assertion must come from a stored key; if it doesn't, the answer has `attestAgain: true`, so the app knows to call `reset()`.

## Files

| File | What it does |
| --- | --- |
| [`src/server.ts`](src/server.ts) | The endpoints, challenges and stored keys |
| [`src/ios.ts`](src/ios.ts) | iOS checks, numbered as in [Apple's validation steps](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server) |
| [`src/android.ts`](src/android.ts) | Android checks, numbered as in [Google's key attestation guide](https://developer.android.com/privacy-and-security/security-key-attestation) |
| [`src/parse.ts`](src/parse.ts) | Tiny CBOR and DER readers. Any CBOR or ASN.1 library does the same. |

## Settings

| Variable | Default |
| --- | --- |
| `IOS_APP_ID` | Not set. `<Team ID>.<bundle ID>`, e.g. `ABCDE12345.com.example.app`. `yarn example demo:ios` fills it in from `examples/0.88/ios/Local.xcconfig`. |
| `IOS_ENVIRONMENT` | `development`. Use `production` for TestFlight and App Store builds. |
| `ANDROID_PACKAGE` | `attest.example`, the example app |
| `ANDROID_SIGNATURE_DIGESTS` | React Native's debug keystore. Your signing certificate's SHA-256; separate several with commas. With Play App Signing, use the app signing key from Play Console. |
| `PORT` | `3000` |

## Before you use this in production

- **Store challenges and keys in your database**, not in memory. Tie users to keys from the assertions their requests carry.
- **Check the token on your real endpoints**, against the raw body, before you parse it. `/verify` shows how, but has no request to act on.
- **iOS: update the counter atomically** (compare and set), so two assertions can't both pass with the same counter.
- **iOS: keep development and production keys apart.** Store the environment with each key, and only accept keys from the one you expect.

The example only does the required checks. These are optional, but worth adding:

| Platform | Check | Why |
| --- | --- | --- |
| iOS | Verify and store the `receipt` from the attestation, then trade it for Apple's [fraud risk metric](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk) | Shows how many keys a device attested: a high number can mean one hacked device serving many fake apps. Needs a DeviceCheck key. The [main README](../../README.md#verifying-on-the-server) has the steps. |
| iOS | Compare `apple_bundle_version_01` with a minimum | Turns away old builds |
| Android | `osPatchLevel` (tag 706) is recent, e.g. within 12 months | Leaked factory attestation keys mostly come from old, unpatched phones |
| Android | Accept `SelfSigned` boot state for custom OSes you trust, such as GrapheneOS, by their `verifiedBootKey` | They fail the boot check by default |
| Android | Read the provisioning info (step 5) | Like Apple's metric: how many certificates Google issued the phone recently |

On a JVM server, use Google's [Kotlin verifier](https://github.com/android/keyattestation) for Android, which covers all of these.

## Good to know

- Android emulators have no secure hardware, so their tokens always fail the root, hardware and boot checks. The library makes no token on them (`getToken()` returns `null`), but the server must not rely on that.
- Some Android 15 and older phones report the package as `UnknownPackage`. The example rejects those, because nothing then ties the key to your app.
- Google rotates its attestation roots occasionally. Refresh them in `src/android.ts` from <https://android.googleapis.com/attestation/root>.

## Tests

`test/verify.test.ts` runs the checks on a real iPhone attestation, a real Android emulator attestation, and real Pixel and Sony chains from [Google's verifier](test/fixtures/google/README.md). The tests pin the clock, so the short-lived certificates in these files don't make them fail.

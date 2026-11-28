---
name: react-native-attest
description: Add @imcsorin/react-native-attest (iOS App Attest and Android Key Attestation) to an existing React Native or Expo app and its backend. Use when the user wants to prove requests come from their real app on a real device, add app attestation or device integrity checks, protect sensitive API calls, or verify attestation tokens on a server.
license: MIT
---

# Add react-native-attest to an app

The library makes tokens on the device. **They prove nothing until the user's server checks them**, so this job always has two parts: the app and the server. Don't stop after the app.

The docs that match the installed version are in `node_modules/@imcsorin/react-native-attest/README.md`. Read its *Usage* and *Verifying on the server* sections before writing code. The reference server is at <https://github.com/imcsorin/react-native-attest/tree/main/examples/server>.

## 1. Look before changing anything

Find out the following. Ask the user only for what you can't find in the code.

| What | Why |
| --- | --- |
| React Native version, and whether the New Architecture is on | The library needs it (the default since 0.76) |
| Expo or bare React Native | Expo needs a development build. Expo Go can't work. |
| iOS deployment target, Android `minSdk` | At least iOS 15.1 and API 24 |
| Where the backend is: same repo, another repo, or none | You'll write the server part there |
| The backend's language and how it stores data | To choose how to verify (step 4) |
| Apple Team ID and bundle ID; Android `applicationId` | The server checks them |
| Which requests are sensitive (payments, rewards, sign-up...) | Only those get tokens |
| What to do with a request that has no valid token | The user's decision. Don't decide it alone. |

If there's no backend, or it's in a repo you can't reach, do the app part, then tell the user exactly what the server must do (step 4) and link the reference server.

## 2. Install

1. Install `@imcsorin/react-native-attest` with the project's package manager. In Expo, use `npx expo install`.
2. **iOS (bare):** add the App Attest entitlement to the app target's `.entitlements` file, and create one if the target has none (check `CODE_SIGN_ENTITLEMENTS` in the Xcode project):
   ```xml
   <key>com.apple.developer.devicecheck.appattest-environment</key>
   <string>development</string>
   ```
   Then run `pod install` in `ios/`. If the project signs manually, tell the user to turn on App Attest for the App ID in their Apple Developer account. Automatic signing does this itself.
3. **Expo:** add the same key under `expo.ios.entitlements` in `app.json` (or `app.config.*`), then rebuild the development build.
4. **Android:** nothing to set up.

TestFlight and App Store builds always use `production`, whatever the entitlement says. The server must expect the matching environment.

## 3. App

The public API is three calls. Follow the README's *Usage* example closely.

- **`configure({ getChallenge, sendAttestation })`**: call it once at app startup (for example in `index.js`), not in a component that mounts more than once. If this install has no key yet, the library attests one in the background. Never make the user wait for it.
- **`getChallenge`** fetches a new challenge from the server. **`sendAttestation(attestation)`** posts a new key's attestation to the server, which must store the key before it can check any `getToken()` token. The library calls it by itself whenever the install needs a new key; the app never calls it. It returns `true` if the server accepted it and `false` if it rejected it, and it **throws** when the server can't be reached. Don't turn a network error into `false`: that throws away an iOS key that's still good.
- **`getToken(body)`** for each sensitive request: build the body string once, pass that exact string, and send the same string as the request body. Put the token in an `Attest-Token` header (or whatever the server reads). It returns `null` when there's no token (a device that can't attest, or attestation waiting to retry): send the request without one. Don't wrap it in error handling; it only throws for mistakes such as calling it before `configure()`.
- **`reset()`** only when the server says it doesn't know the key (for example an `attestAgain: true` field in its answer). Never on sign-in or sign-out (the key belongs to the install, not the user), and never when `getToken()` returns `null` or to retry a failure: the library retries by itself, and replaces keys the device lost.
- The library skips simulators, emulators and other devices that can't attest by itself. The server must never trust the app's word that it can't attest.

## 4. Server

Add, in the backend's own style:

1. **A challenge endpoint.** Make each challenge from 32 random bytes as base64url. Store it on the server for a few minutes, tied to the user or session, and delete it as soon as it's used, even if the check fails. Never reuse one.
2. **Attestation endpoint** (what `sendAttestation` calls). Every token carries its own `challenge`: check it was issued here and use it up first. Do every numbered check in the README's *iOS attestation* and *Android attestation* sections. Then store `keyId`, the public key, the platform, the creation time, and on iOS the environment and a counter of `0`. Answer whether you accepted it.
3. **Assertion check** on each protected endpoint, as middleware **before the body is parsed**: read the raw body and the `Attest-Token` header. Check the token's `challenge` the same way. Find the stored key by `keyId`; if it's unknown, answer so the app calls `reset()`. Check the signature over `clientData = challenge + "\n" + rawBody`, and on iOS the App ID and the counter (store the new counter atomically).
4. **Key rules.** Keys are per install and attested before sign-in, so tie users to keys from the assertions their requests carry. Refuse a key ID that's already stored, except the same iOS key that has never signed an assertion: the app attests it again when your answer got lost. Accept new keys after a reinstall or a new phone.

How to verify, by language:

| Backend | Use |
| --- | --- |
| Node.js / TypeScript | Port the reference server's `src/ios.ts`, `src/android.ts` and `src/parse.ts`. Copy them along with their checks, then wire them to the app's database. |
| JVM (Kotlin, Java) | Google's [keyattestation](https://github.com/android/keyattestation) for Android. For iOS, port the reference server's checks. |
| Anything else | A well-maintained CBOR and X.509 library, and every check from the README. Use the reference server's code as the spec. |

The server also needs:

- Apple's App Attestation root and Google's hardware attestation roots, built in (the reference server has both).
- Google's revocation list (`https://android.googleapis.com/attestation/status`), fetched again when its `max-age` runs out. Fail the check if the list couldn't be fetched.
- Settings for the App ID (`<TeamID>.<bundleId>`), the iOS environment, the Android package name and signing certificate SHA-256 digests. With Play App Signing, that's the app signing key from Play Console, not the upload key. For debug builds, read the digest with `keytool -list -v -keystore android/app/debug.keystore -alias androiddebugkey -storepass android`.

## 5. Test

- Server: write unit tests with the real tokens in the reference server's `test/fixtures`, and make sure a wrong challenge, App ID, package or signature fails. Fix the clock as the reference tests do, or short-lived certificates make them fail.
- App: the iOS Simulator and Android emulators can't attest, so `getToken()` returns `null` there. Full runs need a real iPhone (with a paid Apple Developer account) and a real Android phone. Say so instead of claiming the flow works.

## Rules

- **Never skip, weaken or "temporarily" disable a check** to make a test or a device pass. If a real device fails, report which check failed and why.
- Never let the app check its own token, and never let it tell the server to skip checks.
- When a check fails, the server should give fewer features or flag the user, not block them outright, unless the user asks for that.
- Don't add optional checks (Apple's fraud risk metric, patch level, key age) unless the user asks. List them as next steps instead.

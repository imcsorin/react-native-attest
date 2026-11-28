# react-native-attest

Prove a request comes from **your real app** on a **real device**, using [iOS App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity) and [Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation).

- **Two calls:** `configure()` when your app starts, with two functions that reach your server, then `getToken()` for each request you want to protect. The library handles keys, retries and devices that can't attest.
- **No accounts or API keys:** no Google Cloud project, no Play Integrity, nothing to register. (Apple's optional fraud risk metric needs a DeviceCheck key.)
- **Your server verifies it itself:** a [reference server](examples/server) in plain Node.js shows how.

## How it works

```mermaid
sequenceDiagram
    participant App as Your app
    participant Server as Your server
    Note over App,Server: Once per install, in the background
    App->>Server: Ask for a challenge
    Server-->>App: Random, single-use challenge
    Note over App: Creates a hardware key and<br/>proves it's genuine
    App->>Server: Send the attestation token
    Note over Server: Check it goes back to Apple<br/>or Google, then store the key
    Note over App,Server: For each protected request: getToken(body)
    App->>Server: Ask for a challenge
    Server-->>App: Random, single-use challenge
    Note over App: Signs the challenge and<br/>the body with the same key
    App->>Server: Send the request with the token
    Note over Server: Check the signature over the<br/>challenge and the body it received
```

A script, an emulator, or a copy of your app signed by someone else can't produce tokens that pass these checks. It raises the bar a long way, but it isn't proof against everything: see [Limitations](#limitations).

This follows [Apple's recommended flow](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity): attest a key once, then sign requests with it. Attestation calls Apple's servers and is rate limited, so the library does it only once per install. Tokens are made on the device and aren't rate limited, but each one costs a round trip for the challenge and some CPU, so use them for sensitive requests rather than every request.

## Requirements

| | Minimum |
| --- | --- |
| React Native | New Architecture (the default since 0.76). Tested on 0.88. |
| iOS | iOS 15.1, a real device, and a paid Apple Developer account |
| Android | Android 7 (API 24) |
| Expo | A [development build](https://docs.expo.dev/develop/development-builds/introduction/). Expo Go doesn't work. |

## Installation

```sh
npm install @imcsorin/react-native-attest
```

**iOS:** in Xcode, select your app target, then *Signing & Capabilities* → *+ Capability* → *App Attest*. Then run `pod install` in your `ios` folder.

**Expo:** instead of Xcode, add the entitlement in `app.json`:

```json
{
  "expo": {
    "ios": {
      "entitlements": {
        "com.apple.developer.devicecheck.appattest-environment": "development"
      }
    }
  }
}
```

TestFlight and App Store builds always use `production`, whatever this value says. Your server must expect the matching environment.

**Android:** nothing else to do.

**With a coding agent:** this repo has a [skill](skills/react-native-attest/SKILL.md) that walks an agent such as Claude Code or Codex through setting up the app and your server. Install it with `npx skills add imcsorin/react-native-attest`, or copy the folder into your agent's skills folder.

## Usage

```ts
import { configure, getToken, reset } from '@imcsorin/react-native-attest';

// Once, when your app starts (e.g. in index.js).
configure({
  getChallenge: () => api.getChallenge(),
  sendAttestation: async (attestation) => {
    const result = await api.attest({ attestation }); // Throws when offline.
    return result.ok; // true: your server accepted the key. false: it rejected it.
  },
});

// For each request you want to protect.
async function buy(itemId: string) {
  const body = JSON.stringify({ itemId });
  const token = await getToken(body); // null when there's no token.
  const result = await fetch('https://example.com/buy', {
    method: 'POST',
    body,
    headers: {
      'Content-Type': 'application/json',
      ...(token && { 'Attest-Token': token }),
    },
  }).then((res) => res.json());
  if (result.attestAgain) reset(); // Your server doesn't know the key.
  return result;
}
```

Replace `api` and the URL with your own server. What each part does:

- **`configure()`** sets the library up. If this install has no key yet, it attests one in the background: it gets a challenge, makes a hardware key, and gives its attestation to `sendAttestation` to send to your server. Later launches reuse the key and contact no one.
- **`sendAttestation`** gives a new key's attestation to your server. It isn't a `getToken()` token and never goes on your requests: your server checks it once to see the key is genuine, stores the key, then checks every `getToken()` token against that stored key. You don't call it yourself: the library calls it whenever this install needs a new key (first launch, after the device lost its key, after `reset()`, when retrying).
- **`sendAttestation` returns your server's answer**, so the library knows whether to use the key: `true` if your server accepted it, `false` if it rejected it. Throw when your server can't be reached, rather than returning `false`: `false` throws the key away, while a throw lets iOS try the same key again.
- **`getToken(body)`** makes a token for one request. Pass the exact body you send (make the string once, as above), or nothing for a request without a body. The token covers the body, so nobody can copy it onto another request. If attestation is still running, it waits for it.
- **`reset()`** throws the key away and makes a new one. Call it only when your server says it doesn't know the key (the example server answers `attestAgain: true`), e.g. after your server lost its stored keys. Without it, that install's tokens keep failing until the app is reinstalled. Don't call it on sign-in or sign-out (the key belongs to the install), or when `getToken()` returns `null` (the library retries by itself).
- **`null`** means there's no token to send: the device can't attest (such as the iOS Simulator and Android emulators), or attestation failed and is waiting to try again. Send the request without a token. In development, a console warning says why.
- **Your server makes a new challenge for every call**, from at least 16 random bytes. 32 random bytes as base64url is a good choice (the example server does this).

The library handles the rest:

- It skips devices that can't attest, without asking your server for a challenge.
- It makes one key per install, and calls made while it's attesting wait for it rather than make another.
- After a failure it waits before trying again, as Apple asks: 1 minute, doubling up to 4 hours. Until then `getToken()` returns `null` straight away.
- It uses a new key only once your server accepts it.
- It replaces a key the device can no longer use, e.g. after a restore from backup, by attesting a new one.
- It keeps the key across launches: the key ID in the iOS Keychain, the key in the Android Keystore. Neither is backed up or moved to a new phone.

Nothing throws when attestation fails. Only mistakes in your code throw, such as calling `getToken()` before `configure()`.

> [!WARNING]
> Don't let the app tell your server it can't attest so the server skips its checks. A modified app can say the same. Treat a request without a valid token as less trusted: allow fewer features, and look into users who often send none. Apple gives the same advice: many "unsupported" results from one user can mean tampering.

If your app already has millions of users, they all attest on their first launch with the library. Apple asks large apps to [roll attestation out gradually](https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service), so ship `configure()` to a share of users at a time.

<details>
<summary><b>What happens in edge cases</b></summary>

<br>

| Situation | What the library does |
| --- | --- |
| App reinstalled, restored from backup, or moved to a new phone | Hardware keys don't move with the data. `getToken()` notices the key is invalid, returns `null`, and attests a new one. |
| iOS: app runs before the phone is first unlocked after a restart | The Keychain is locked, so `getToken()` returns `null`, instead of making a new key. It reads the key again on the next call. |
| Apple's service can't be reached (iOS) | The key is kept and reused on the next try, as Apple asks. Any other failure discards it. |
| `sendAttestation` throws | iOS keeps the new key and attests it again on the next try. Android makes a new one, because each attestation needs a new key there. |
| Several users sign in on one phone | They share the install's key. The key proves the app and the device; your server ties users to it. |
| An Android device that needs a system update | It counts as a device that can't attest until the app restarts. |

</details>

## Verifying on the server

> [!IMPORTANT]
> A token proves nothing until your server checks it. Never trust the app to check its own token.

Your server sees two kinds of token:

- An **attestation**, once per install, from `sendAttestation`. Check it, then store the key.
- An **assertion**, from `getToken(body)`, with each protected request. Check it with the stored key.

Every token is base64-encoded JSON with `platform`, `type` (`attestation` or `assertion`), `keyId` and `challenge`. Below, `challengeHash` means `SHA-256(UTF-8 bytes of challenge)`. For an assertion, `clientData` is the challenge, a newline, then the request body exactly as received (`challenge + "\n" + body`, an empty body for a request without one), and `clientDataHash` means `SHA-256(UTF-8 bytes of clientData)`.

On both platforms:

- **Reject any challenge your server didn't issue or has already seen.** Use it up before the other checks, so a failed token can't be tried again.
- **For an assertion, check the token before you parse the body**, using the raw body you received. Then the request you act on is the one the app signed.
- After an attestation passes, store `keyId` and the key's public key. On iOS, also store its environment (`development` or `production`), and accept assertions only from keys of the environment you expect: Apple keeps the two apart.
- Answer the attestation so the app knows whether you accepted the key. If your answer gets lost, an iOS app attests the same key again, so accept a stored key again if it hasn't signed an assertion yet. Refuse any other key ID you've already stored.
- There's one key per install, attested before anyone signs in. Tie users to keys from the assertions their requests carry. A user gets a new key after a reinstall or on a new phone.
- When an assertion comes from a `keyId` you don't know, tell the app (the example server answers `attestAgain: true`), so it calls `reset()`. Otherwise that install keeps signing with a key you can't check.
- When a check fails, give the user fewer features or watch them more closely, rather than blocking them outright. Apple recommends this too.

<details>
<summary><b>iOS attestation</b>: <code>{ "platform": "ios", "type": "attestation", "keyId": "...", "challenge": "...", "attestation": "&lt;base64 CBOR&gt;" }</code></summary>

<br>

Follow [Apple's validation steps](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server):

1. The `x5c` certificate chain leads to the [Apple App Attestation Root CA](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem).
2. The nonce extension equals `SHA-256(authData ‖ challengeHash)`.
3. `rpIdHash` equals `SHA-256("<TeamID>.<bundleId>")`.
4. `SHA-256(public key)` equals `keyId`, the counter is `0`, and the AAGUID is `appattest` followed by seven zero bytes (production), or `appattestdevelop` or `appattestsandbox` (development; Apple's docs name both).
5. If the authenticator data has extensions, `apple_validation_category_01` shows how the app was distributed. In production, accept TestFlight (`2`) and App Store (`4`).
6. If you set a minimum, `apple_bundle_version_01` (the build number) is at least that.
7. The `receipt` in `attStmt` is valid: a PKCS #7 signature that leads to [Apple Root CA - G3](https://www.apple.com/certificateauthority/AppleRootCA-G3.cer), with your `<TeamID>.<bundleId>` in field 2, this key in field 3, and a creation time (field 12) no more than 5 minutes old.

Then store the leaf certificate's public key with a counter of `0`, and store the receipt. You can trade it for Apple's [fraud risk metric](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk): how many keys the device attested in the last 30 days. That metric is how you spot one compromised device serving many fake clients. It's optional, and it needs an Apple key:

1. In your Apple Developer account, create a key with DeviceCheck enabled.
2. POST the base64 receipt to `https://data.appattest.apple.com/v1/attestationData` (`data-development.appattest.apple.com` for development). Put a JWT signed with that key in the `Authorization` header, made the same way as an [APNs provider token](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns).
3. Apple answers with a new receipt. Store it in place of the old one. Its field 17 is the metric; a low number is good.
4. Repeat before the receipt expires (field 21), but not before its field 19 date, or Apple answers `304`.

</details>

<details>
<summary><b>iOS assertion</b>: <code>{ "platform": "ios", "type": "assertion", "keyId": "...", "challenge": "...", "assertion": "&lt;base64 CBOR&gt;" }</code></summary>

<br>

The assertion decodes to `{ signature, authenticatorData }`.

1. The `signature` is valid for `SHA-256(authenticatorData ‖ clientDataHash)` with the stored public key (ECDSA P-256, SHA-256).
2. `rpIdHash` (the first 32 bytes of `authenticatorData`) equals `SHA-256("<TeamID>.<bundleId>")`.
3. The counter (bytes 33–36) is greater than the stored one. Then store the new counter.
4. If the authenticator data has extensions (iOS 27 and later), check `apple_validation_category_01` and `apple_bundle_version_01` as in the attestation. They start right after the counter, at byte 37. iOS 27 also sets the attested-data flag (`0x40`) without adding credential data, so don't expect any.

If the app sends protected requests in parallel, a request can arrive after a newer one and fail step 3. That's normal, not fraud: reject it and let the app retry with a new assertion.

</details>

<details>
<summary><b>Android attestation</b>: <code>{ "platform": "android", "type": "attestation", "keyId": "...", "challenge": "...", "certificateChain": ["&lt;base64 DER&gt;", ...] }</code> (leaf first)</summary>

<br>

Follow [Google's key attestation guide](https://developer.android.com/privacy-and-security/security-key-attestation). On a JVM server, Google recommends its [Kotlin verifier library](https://github.com/android/keyattestation), which covers these checks.

1. The chain leads to one of [Google's hardware attestation roots](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate), and no certificate is on the [revocation list](https://android.googleapis.com/attestation/status).
2. Every certificate except the leaf is within its dates, with one exception. Factory-provisioned chains (the certificate under the root has a serial number in its subject) stay trusted after they expire, because their keys can't be rotated. Remote Key Provisioning certificates must not be expired. Skip the leaf's dates, since the device sets them.
3. Only the leaf has the attestation extension (`1.3.6.1.4.1.11129.2.1.17`). A copy in any other certificate means someone used an attested key to sign a fake certificate.
4. `keyId` equals `SHA-256(0x04 ‖ X ‖ Y)` of the leaf's public key, the same definition Apple uses.
5. In the leaf's attestation extension:
   - `attestationChallenge` equals `challengeHash`.
   - `attestationSecurityLevel` is `TrustedEnvironment` or `StrongBox`, and `keyMintSecurityLevel` is the same.
   - `origin` in `hardwareEnforced` is `GENERATED`, not imported.
   - `rootOfTrust` in `hardwareEnforced` has `deviceLocked = true` and `verifiedBootState = Verified`. To accept a custom OS such as GrapheneOS, also accept `SelfSigned` when `verifiedBootKey` is one you trust.
   - `attestationApplicationId` contains your package name and your signing certificate's SHA-256 digest. With Play App Signing, that's the app signing key shown under *App integrity* in Play Console, not your upload key. To turn away old builds, also check its version (your `versionCode`). Some devices on Android 15 and earlier can't identify the app and report the package as `UnknownPackage`. Google's verifier lets that through on older Android versions by default. The example server rejects it, because then nothing ties the key to your app, so expect a few real devices to fail this check.
   - Recommended: `osPatchLevel` in `hardwareEnforced` is recent, e.g. within 12 months. Judge by this one only: Google says vendor and boot patch levels often lag behind on up-to-date phones.
6. Optionally, reject factory-provisioned chains (the certificate under the root has a serial number in its subject). Only factory keys can leak, but many devices launched before Android 16 use them.
7. Optionally, read the provisioning info (`1.3.6.1.4.1.11129.2.1.30`, CBOR) in the certificate right above the leaf, which Remote Key Provisioning chains have. Key `1` is how many attestation certificates Google issued the device in the last 30 days: like Apple's fraud risk metric, a high number can mean one device serving many fake clients. Key `6` is `true` if the device was reported lost.

Then store the leaf certificate's public key.

</details>

<details>
<summary><b>Android assertion</b>: <code>{ "platform": "android", "type": "assertion", "keyId": "...", "challenge": "...", "signature": "&lt;base64 DER&gt;" }</code></summary>

<br>

1. The `signature` is valid for the UTF-8 bytes of `clientData` with the stored public key (ECDSA P-256, SHA-256).

Android has no counter, so the single-use challenge is what stops replays.

</details>

The [example server](examples/server) does the required checks in four short files of plain Node.js, with no dependencies, and lists the optional ones you may want to add. Use it as a starting point for your own.

## Try it

The [example app](examples/0.88) and [example server](examples/server) run the whole flow on your phone and show each check passing or failing. See [CONTRIBUTING.md](CONTRIBUTING.md#try-the-example-app) to run them.

## Limitations

- **iOS:** the Simulator can't attest, and neither can Mac Catalyst and iPhone or iPad apps running on a Mac. Macs can attest from macOS 27, but the library doesn't support them. App Attest keys can't be deleted; `reset()` only forgets the key ID, and the key stays on the device until the app is uninstalled. On iOS 15.4 and later, the full app can read what your App Clip stored in the Keychain, so it keeps using the key your App Clip made, as Apple asks. Its attestations already use the full app's App ID, so your server needs no changes. Before iOS 15.4, the full app makes a new key. Extensions have their own keys, and Apple supports App Attest only in Action, SSO and watchOS extensions, even where Apple's `isSupported` says otherwise.
- **iOS:** on a jailbroken device, injected code can still ask your genuine app for tokens. Apple's fraud risk metric (see [iOS attestation](#verifying-on-the-server)) is the way to spot one device serving many clients.
- **Android:** emulators have no secure hardware, so they can't attest. A modified app that skips this check still only gets software-only certificates, which fail the server's root check.
- **Android:** some older devices have factory attestation keys that have leaked. Until Google revokes them, they can be used to forge a passing chain. Devices launched with Android 16 use only Remote Key Provisioning, which isn't affected. To lower the risk, require a recent security patch, and reject factory-provisioned chains if you can turn those devices away (see [Android attestation](#verifying-on-the-server)).
- **Android:** attestation is optional on devices that launched with Android 7, and required from Android 8. On a device that launched with Android 7 without it, attestation fails, or makes a chain that fails the server's root check.
- **Android:** this library doesn't use Play Integrity, so you don't need a Google Cloud project. On Android 13 and later, Play Integrity's device verdict comes from the same key attestation, so the device checks are much the same. What you miss is the "installed from Google Play" check and Google's other signals, such as risky apps running alongside yours.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## License

[MIT](LICENSE)

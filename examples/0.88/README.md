# Example app (React Native 0.88)

A one-screen app that runs the full flow against the [example server](../server). On first launch, `configure()` attests a key in the background, and the screen lists every check the server ran with a ✓ or ✗. Tap **Verify with server** to send a request with a token from `getToken()` and see its checks. **Reset key** calls `reset()` to try the flow again; a real app calls it only when its server doesn't know the key.

It uses the library straight from this repo, so changes to `src/`, `ios/` or `android/` show up here.

## Run it

From the **repo root**, after the [setup steps](../../CONTRIBUTING.md#setup):

```sh
yarn example demo:ios      # real iPhone: first paired one, or add --device <udid>
yarn example demo:android  # connected Android phone, or boots an emulator
```

This starts the server and Metro, builds the app, installs it and opens it. Press <kbd>Ctrl</kbd>+<kbd>C</kbd> to stop everything.

For an iPhone, first copy [`ios/Local.xcconfig.example`](ios/Local.xcconfig.example) to `ios/Local.xcconfig` and fill in your Apple team ID and a bundle identifier. Git ignores this file.

## What to expect

| Where | Result |
| --- | --- |
| iPhone | **Attestation verified** at launch, then **Request verified** |
| Android phone with a locked bootloader | Same |
| iOS Simulator | **No token** (App Attest needs real hardware) |
| Android emulator | **No token** (no secure hardware for keys) |

## Files

- [`src/attestFlow.ts`](src/attestFlow.ts): the client-side flow. Start here: it's the part to copy into your app.
- [`src/App.tsx`](src/App.tsx): the screen.
- [`src/verifyServer.ts`](src/verifyServer.ts): talks to the example server. Replace it with calls to your own server.
- [`scripts/demo.mjs`](scripts/demo.mjs): the `demo:ios` and `demo:android` commands.
- [`ios/Signing.xcconfig`](ios/Signing.xcconfig): default signing settings, overridden by your `ios/Local.xcconfig`.

# Contributing

Thanks for helping out! Small fixes, docs improvements and bug reports are all welcome. Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Project layout

| Folder | What's inside |
| --- | --- |
| [`src/`](src) | The JavaScript API (`configure`, `getToken`, `reset`) |
| [`ios/`](ios) | iOS code (Objective-C, App Attest) |
| [`android/`](android) | Android code (Kotlin, Key Attestation) |
| [`examples/0.88/`](examples/0.88) | Example app. One folder per React Native version. |
| [`examples/server/`](examples/server) | Example server that verifies tokens |

### How a call flows

1. [`src/index.tsx`](src/index.tsx) checks the arguments, applies the rules shared by both platforms (retry delay, one attestation at a time), and calls the native module.
2. [`src/NativeReactNativeAttest.ts`](src/NativeReactNativeAttest.ts) is the contract between JavaScript and native code. React Native's codegen turns it into the native interfaces when you build the app.
3. [`ios/ReactNativeAttest.mm`](ios/ReactNativeAttest.mm) and [`android/.../ReactNativeAttestModule.kt`](android/src/main/java/com/reactnativeattest/ReactNativeAttestModule.kt) implement it. Each file starts with numbered links to the Apple or Google docs it follows, and the code cites them as `[n]`. Comments marked "Our choice" cover what the docs leave open.

To change the native API, edit `NativeReactNativeAttest.ts`, then both native files, then rebuild the example app.

> [!CAUTION]
> Never rename the iOS Keychain service or the Android Keystore alias prefix (both are `react-native-attest`). Stored keys are found by these names, so renaming them strands every user's key.

## Setup

1. Install the [Node.js](https://nodejs.org/) version listed in [`.nvmrc`](.nvmrc). With [nvm](https://github.com/nvm-sh/nvm), run `nvm use`.
2. Enable Yarn with `corepack enable`. This repo uses Yarn workspaces, so npm won't work.
3. Install everything from the root folder:

   ```sh
   yarn
   ```

4. For iOS, install the CocoaPods dependencies. Repeat this whenever native dependencies change.

   ```sh
   cd examples/0.88
   bundle install
   bundle exec pod install --project-directory=ios
   ```

If you haven't built a React Native app before, follow the official [environment setup](https://reactnative.dev/docs/set-up-your-environment) first.

## Try the example app

Run these from the root folder:

```sh
yarn example start    # start Metro (the JavaScript bundler)
yarn example ios      # run on the iOS Simulator
yarn example android  # run on an Android emulator
```

On a simulator or emulator, attestation can't pass: the app shows **No token** on both the iOS Simulator and Android emulators. To see a real pass, use a phone:

```sh
yarn example demo:ios      # first paired iPhone, or add --device <udid>
yarn example demo:android  # connected phone, or boots an emulator
```

The demo starts the [example server](examples/server) and Metro, then builds, installs and opens the app. Tap **Verify with server** to see every check pass or fail.

> [!NOTE]
> **iPhone signing:** an iPhone build needs your own Apple team. Copy `examples/0.88/ios/Local.xcconfig.example` to `Local.xcconfig` in the same folder, and fill in your team ID and a bundle identifier. Git ignores this file, and the demo passes your App ID to the example server. Android and the Simulator don't need it.

## Making changes

The example app uses the library from this repo, so your changes show up there:

- **JavaScript** (`src/`): changes reload instantly.
- **Native code** (`ios/`, `android/`): rebuild the app.

To edit native code in an IDE:

- **Xcode:** open `examples/0.88/ios/AttestExample.xcworkspace`. The library is under *Pods → Development Pods → ReactNativeAttest*.
- **Android Studio:** open `examples/0.88/android`. The library is under *imcsorin_react-native-attest*.

## Checks

Run these before opening a pull request. CI runs them too, and builds both example apps.

```sh
yarn typecheck    # TypeScript
yarn lint         # ESLint and Prettier (add --fix to fix formatting)
yarn test         # library unit tests
yarn server test  # example server tests
```

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en). A git hook checks this when you commit.

| Prefix | Use for |
| --- | --- |
| `fix:` | Bug fixes |
| `feat:` | New features |
| `docs:` | Documentation only |
| `test:` | Adding or updating tests |
| `refactor:` | Code changes that don't change behavior |
| `chore:` | Tooling, CI, dependencies |

## Sending a pull request

> **First pull request?** This free series explains how: [How to Contribute to an Open Source Project on GitHub](https://app.egghead.io/playlists/how-to-contribute-to-an-open-source-project-on-github).

- Keep it small and focused on one change.
- Make sure the [checks](#checks) pass.
- Update the README if you change behavior.
- For changes to the API or the token format, open an issue first so we can agree on the approach.

## Adding a React Native version

Each React Native version gets its own example folder. To add one (say `0.89`):

1. Copy `examples/0.88` to `examples/0.89`, and update its `package.json` (name and React Native versions).
2. Replace `0.88` with the new folder in [`turbo.json`](turbo.json) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml), so CI builds it.
3. Add it to [`examples/README.md`](examples/README.md), and update the paths in this file.

## Releasing

For maintainers. [release-it](https://github.com/release-it/release-it) bumps the version, tags the commit, publishes to npm and creates the GitHub release:

```sh
yarn release
```

It asks which version to release, and adds the changes since the last release to [`CHANGELOG.md`](CHANGELOG.md). For the first release, pick *minor* to go from `0.0.0` to `0.1.0`.

# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for security problems.

Report them privately through [GitHub's vulnerability reporting](https://github.com/imcsorin/react-native-attest/security/advisories/new). Include what you found, how to reproduce it, and what an attacker could do with it.

You'll get a reply as soon as possible. Once a fix is released, the advisory is published and you're credited, unless you'd rather not be.

## Supported versions

Only the latest release gets security fixes.

## Scope

This covers the library (`src/`, `ios/`, `android/`) and the [example server](examples/server)'s verification logic, since others may copy it. Weaknesses in Apple's App Attest or Android's Key Attestation themselves should go to Apple or Google.

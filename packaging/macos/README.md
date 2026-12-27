# Apple Silicon release signing

English | [简体中文](README.zh-CN.md)

The regular [macOS CI](../../.github/workflows/macos-ci.yml) and local
`build-dmg.sh` build a development-only ad-hoc signed artifact. They do not
require signing credentials. Older public alpha assets may also be ad-hoc
signed. Do not treat those artifacts as notarized or bypass Gatekeeper.

For **all newly published releases** (including prereleases), the
[release workflow](../../.github/workflows/macos-dmg.yml) first runs the
release compatibility gate, builds and smoke-tests the development DMG, then
passes its checksummed artifact to a separate protected Apple Silicon runner.
Only the protected job may access signing credentials.

## Configure the protected job

A maintainer with Apple Developer Program and App Store Connect access must
create the GitHub environment **macos-release** in this repository, restrict
deployments to the intended protected release tags, and configure required
reviewer approval. Store the following values as **environment secrets**, not
repository-wide secrets, in workflow files, in commits, issues, or chat:

| Secret | Value |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12_BASE64` | Base64 of a Developer ID **Application** certificate and its corresponding private key exported as PKCS#12 (.p12). Include the valid signing chain. |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | Password used for that export. |
| `APPLE_DEVELOPER_TEAM_ID` | The ten-character Apple Developer team ID. |
| `APPLE_NOTARY_KEY_P8_BASE64` | Base64 of an App Store Connect team API private key (.p8) authorized for notarization. |
| `APPLE_NOTARY_KEY_ID` | The App Store Connect API key ID. |
| `APPLE_NOTARY_ISSUER_ID` | The App Store Connect team API issuer UUID. |

Use least-privilege credentials dedicated to this repository. Rotate/revoke
them if exposed or expired. Do not commit the private keys or export them to
logs. A missing or invalid credential must fail the public macOS asset job;
there is no ad-hoc fallback.

The protected runner verifies the tag and original development DMG, copies its
app into an isolated stage, imports the Developer ID Application certificate
into a randomly password-protected temporary keychain, signs the nested
daemon and app bundle inside-out with hardened runtime and secure timestamps,
and creates and signs the distribution DMG. It requires an explicit
`Accepted` result and readable submission log from `notarytool`, then staples
and validates the ticket. The temporary keychain and credential files are
removed before launching the signed app. The final DMG and application must
pass signature, architecture, bundle metadata, Gatekeeper assessments, and the
same disposable HTTPS startup/shutdown smoke test as development builds.
The SHA-256 checksum is computed from the final stapled bytes only after these
checks. The signing job never publishes a GitHub release; the separate
upload job verifies the complete pair before attaching it, refusing to
overwrite an existing release DMG or checksum. If a partial upload has
occurred, investigate and repair it manually rather than replacing pinned
assets automatically.

The [Apple notarization guide](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
and [GitHub runner certificate guide](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)
describe the signing and keychain requirements.

## Acceptance

Offline policy regression tests (no real Apple credentials):

```sh
python3 -m unittest discover -s packaging/macos -p 'test_*.py'
bash -n packaging/macos/build-dmg.sh
bash -n packaging/macos/smoke-app.sh
```

The tests cover failure propagation, credential validation, notarization
response handling, checksum ordering and preservation of prior output. They
do not substitute for real signing or notarization.

After configuring genuine credentials and intentionally publishing an eligible
release, review the protected runner's Apple notary submission log and check
the final asset on a different clean Apple Silicon Mac. Use a fresh browser
download under normal security protections; verify SHA-256 and
`xcrun stapler validate <downloaded-dmg>`, then open the DMG, drag the app
to Applications, and verify first launch, menu bar, Web UI and shutdown
using disposable state. Test an upgrade before relying on production volumes.
These real tests and credentials are required to complete #85.

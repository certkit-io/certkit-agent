# CertKit Agent update signing

The release workflow signs each release once. The CertKit app verifies it before offering an update. The installed agent independently verifies it before replacing its executable. A compromised app alone cannot authorize a new binary through self-update.

Keep the existing poll API, Caddy proxy, update scheduling, lock behavior, and installers. Add one release asset and one GitHub secret. Leave branch protection and approval settings unchanged. No database migration, customer setup, or new runtime dependency is needed.

**Keep today's version rules.** The app normally offers newer versions. The agent skips an identical version. It can still accept a correctly signed older release if instructed to do so. Signing the tag prevents relabeling a release. [Preventing replay of an older release](https://theupdateframework.io/docs/security/) is outside this change.

## 1. Agree on the signed bytes

| Item | Format |
| --- | --- |
| Existing asset | `certkit-agent_SHA256SUMS.txt`, unchanged |
| New asset | `certkit-agent_SHA256SUMS.sig`, one raw 64-byte [Ed25519 signature](https://pkg.go.dev/crypto/ed25519) |
| Signed message | UTF-8 bytes of the exact release tag, one LF byte (`0x0A`), then the original checksum file bytes |

Use the workflow's tag format, including the leading `v` and any prerelease suffix. Verify the original bytes before parsing the checksum file. Never trim, sort, or normalize line endings.

## 2. Sign releases in GitHub Actions

Work in `certkit-agent`.

1. Generate a dedicated key pair once on a trusted machine using the existing Go key helpers in `crypto/crypto.go`. Use their unpadded Base64URL encoding. Back up the private key securely and store it as `AGENT_RELEASE_PRIVATE_KEY` in the existing GitHub `release` environment. Embed only the public key in the Go agent and C# app. Leave registration keys alone.
2. Add a small Go helper in `crypto/release.go` for constructing and verifying the signed message. Add a release-only command in `cmd/sign-release` that reads the private key from the environment, signs the tag and checksum file, and checks its output against the embedded public key. Fail on a missing or incorrect key. Never print the secret or put it on the command line.
3. In `.github/workflows/release.yml`, give the final `release` job access to the [release environment](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments). Check out the source and set up Go before downloading artifacts. Pass the secret only to the signing step.
4. Sign immediately after **Assemble release files**, using `inputs.tag`. This covers the final Windows EXE and MSI after any Authenticode signing, plus both Linux binaries. Require release signing even when Windows signing is disabled.
5. Explicitly add `dist/certkit-agent_SHA256SUMS.sig` to the draft upload. The current `dist/*.txt` pattern misses it. Stop before upload on signing failure. Keep the existing manual draft publication step.

## 3. Verify before the app offers an update

Work in `CertKit/Frontend/src/CertkitFrontend`.

1. In `Agents/AgentVersionCheckService.cs`, fetch the checksum and signature files when refreshing the hourly GitHub release cache. Verify with BouncyCastle's `Ed25519Signer`, already used in `Agents/RequestVerifier.cs`. Use GitHub's raw `tag_name` because the app's version parser strips suffixes.
2. For each supported executable, require exactly one matching filename and a valid SHA-256 in the signed file. Compare it with GitHub's asset digest. Cache and display a release only after verification succeeds. On invalid or missing data, log the tag and reason, suppress the offer, and retry on a later refresh. Never fall back to an unsigned release.
3. In `Controllers/AgentApiController.cs`, keep `BuildUpdateSignal` returning `version`, `download_url`, and `sha256`. Use the verified tag, the corresponding versioned proxy URL, and the signed hash. Older agents still need that hash. Apply the existing five-minute request expiry even when verification leaves no release to offer. Continue serving normal configuration polls.

Caddy continues to proxy files directly. The app verifies release metadata before sending the URL. The agent checks the actual bytes delivered to the host.

## 4. Verify before the agent installs

Work in `agent/agent.go` and `selfupdate/selfupdate.go`.

1. Keep the existing update trigger and container skip. Derive the expected executable name from the running agent's OS and architecture. Validate the tag before using it in a URL. Fetch all three files from the same versioned directory on the configured CertKit proxy. Avoid `latest` URLs, which can change between requests.
2. Fetch the checksum file and signature first, with timeouts and small response limits. Verify the signature using the embedded key and the poll's exact version. Require one valid checksum for the expected filename. Ignore the poll's hash on signing-capable agents.
3. Pass the signed hash to the existing `downloadAndVerify`. Only after it succeeds, use the current replacement and restart logic on Windows and Linux.
4. On verification failure, discard temporary files, keep the existing executable running, log the reason, and use `api.ReportAgentError` to report it. Never retry with checksum-only verification.

## 5. Test and roll out in order

1. **Test both verifiers.** Share one test public key, tag, checksum file, and signature between Go and C# tests. Store test bytes as Base64 to avoid line ending changes. Both must accept the example and reject a changed tag, altered file, wrong key, bad or missing signature, and duplicate or missing target entry. Confirm the app withholds invalid updates and the agent rejects a modified binary even when the poll hash matches it.
2. **Rehearse two signed updates in staging.** Use two signed builds, A and B. Exercise an older agent upgrading to A, then A upgrading to B. Point staging at the exact test tags because production discovers the latest stable release. Check Windows under LocalSystem and Linux under systemd, including a locked agent. Confirm restart, version reporting, and continued certificate polling after a rejected update.
3. **Deploy the app verifier first.** Until the first signed release is published, unsigned releases will temporarily disappear from update offers. Publish the verified draft containing the new agent, clear the existing agent version cache in Admin, and confirm the app offers the expected tag.
4. **Update internal hosts, then customers.** Document the first enforcing version and locked-agent behavior in `README.md` and `HOW-IT-WORKS.md`. The first upgrade relies on the old agent's checksum check and the app's verification. Customers needing independent assurance for that first install should verify it separately. Confirm agent-side enforcement again on the next signed production release.
5. **If verification fails in production**, pause distribution and inspect the rejected tag and logs. If the assets are wrong, publish a corrected signed release. Keep verification enabled.

## Remaining risks

- Anyone able to use the workflow's signing secret can authorize a release.
- For planned rotation, deploy an app that trusts both public keys and sign a transition agent that trusts both keys with the old key. Agents that miss that release may need a manual update.
- Initial install scripts and other platform capabilities retain their current trust model.

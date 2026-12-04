# Security

## Reporting a vulnerability

Use the ["Report a vulnerability"](https://github.com/gruntwork-io/docker-credential-gruntwork/security/advisories/new)
button in the Security tab. Please don't disclose the issue publicly until we have addressed it.

## Verifying a release

Each release has a `SHA256SUMS` file, signed with Gruntwork's GPG key and with keyless cosign.
Each binary also has a GitHub build provenance attestation.

The release also includes `docker-credential-gruntwork-signing-key.asc`, plus `SHA256SUMS.sig`
and `SHA256SUMS.pem`, the signature and certificate from the cosign bundle. Import Gruntwork's GPG
key from gruntwork.io, as below, and not from the release. Anyone who could replace the binaries
could replace the `.asc` too.

```sh
VERSION=v0.1.0
BASE=https://github.com/gruntwork-io/docker-credential-gruntwork/releases/download/${VERSION}
curl -fsSLO "${BASE}/SHA256SUMS"
curl -fsSLO "${BASE}/SHA256SUMS.gpgsig"
curl -fsSLO "${BASE}/SHA256SUMS.sigstore.json"
```

GPG:

```sh
curl -fsSL https://www.gruntwork.io/.well-known/pgp-key.txt | gpg --import
gpg --verify SHA256SUMS.gpgsig SHA256SUMS
```

Cosign:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/gruntwork-io/docker-credential-gruntwork/.github/workflows/release.yml@refs/heads/main
```

Then check the binary you downloaded against `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

In PowerShell, compare `(Get-FileHash <binary>).Hash` with the binary's line in `SHA256SUMS`.

GitHub attestation:

```sh
gh attestation verify docker-credential-gruntwork-x86_64-unknown-linux-musl \
  --repo gruntwork-io/docker-credential-gruntwork \
  --signer-workflow gruntwork-io/docker-credential-gruntwork/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

# Architecture

OpenTofu and Terragrunt run `docker-credential-gruntwork get` each time they pull from
`registry.gruntwork.io`. They pass the server address on stdin and read back a username and a
registry token, a JWT. Each run is a separate process. Only the token cache on disk outlives it.

```text
OpenTofu / Terragrunt --stdin/stdout--> docker-credential-gruntwork --HTTPS--> Gruntwork API
                                                     |
                                                     +--> token cache
```

## Connections

- **Gruntwork API.** The helper calls `POST <GRUNTWORK_API_BASE_URL>/registry/token`, with a
  credential as the bearer token. The API answers with a registry token. The helper retries 5xx
  responses and connection failures a few times with backoff.
- **GitHub Actions.** The helper mints an OIDC token from `ACTIONS_ID_TOKEN_REQUEST_URL`, with the
  same retries.
- **The registry.** The helper never contacts it. OpenTofu or Terragrunt sends it the token.
- **`terragrunt login`.** The helper reads the tokens Terragrunt saves in
  `<config dir>/terragrunt/tokens.json`, and never writes them.
- **CI.** The helper reads an OIDC token from `GRUNTWORK_OIDC_TOKEN`, and picks a cache directory
  for GitHub Actions and GitLab CI.

## Credentials

`get` returns the first of:

1. `GRUNTWORK_REGISTRY_ACCESS_TOKEN`.
2. A cached token valid for 10 more minutes.
3. A token exchanged for `GRUNTWORK_OIDC_TOKEN`, a CI OIDC token whose `aud` is
   `https://api.prod.app.gruntwork.io`.
4. In GitHub Actions (`GITHUB_ACTIONS=true`), a token exchanged for an OIDC token minted for that
   `aud` with `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, which the
   runner sets when the job grants `id-token: write`. Each exchange mints a new one.
5. A token exchanged for an unexpired `terragrunt login` token, trying each org in org id order
   until one is accepted. The first org that accepts wins.

An unusable `GRUNTWORK_REGISTRY_ACCESS_TOKEN`, such as an expired one, fails `get`. So does an
unusable `GRUNTWORK_OIDC_TOKEN`, expired or for another `aud`, once the cache misses. Neither falls
back to the next source.

`get` reads neither `GRUNTWORK_OIDC_TOKEN` nor the `terragrunt login` tokens while the cache has a
usable token. A cached token outlives the credential it came from: an expired OIDC token, a
logout, or a switch to another org. Delete the token file to stop using it.

## Caching

The cache has one token file per registry host. `get` reads it without a lock. On a miss, it
locks that host, reads again, and only then exchanges, so concurrent `get`s exchange once. It
writes the new token to a temporary file and renames it into place, so a reader never sees half a
token. `get` waits up to 120 seconds for the lock, longer than minting a GitHub OIDC token and one
exchange, with all their retries.

If the cache cannot be opened, read, locked or written, `get` goes on without it and prints the
reason on stderr. A cache directory `get` refuses, such as one another user created first, costs
an exchange on every `get`. `list` prints `{}` instead, with the same reason on stderr.

| Environment | Unix | Windows |
| ----------- | ---- | ------- |
| GitHub Actions (`GITHUB_ACTIONS=true`) | `$RUNNER_TEMP/gruntwork-registry/` | `%RUNNER_TEMP%\gruntwork-registry\` |
| GitLab CI (`GITLAB_CI=true`) | `<temp>/gruntwork-registry-<uid>/<CI_JOB_ID>/` | `%LOCALAPPDATA%\gruntwork-registry\<CI_JOB_ID>\` |
| Elsewhere | `<temp>/gruntwork-registry-<uid>/` | `%LOCALAPPDATA%\gruntwork-registry\` |

The helper tries to give each user on a machine, and each CI job, its own cache. It trusts the
machine it runs on. Root, an administrator, the runner's operator, and any process running as the
same user can read the cached tokens or plant their own.

On Unix, `get` also refuses a cache directory another user could change. On Windows, it checks no
owner or permissions and refuses only a junction in place of the cache directory. The directory
inherits its parent's ACL, so on a self-hosted runner, anyone who can read the runner's install
directory can usually read the cache.

## Actions

| Action    | Behaviour |
| --------- | --------- |
| `get`     | Reads a server address from stdin and prints `{"Username":"gruntwork","Secret":"<jwt>"}`. For any host but the registry, prints `credentials not found in native keychain` and exits 1. |
| `list`    | Prints `{"<registry host>":"gruntwork"}` when a cached token is valid for 10 more minutes, otherwise `{}`. |
| `store`   | Prints `not implemented` and exits 1. |
| `erase`   | Prints `not implemented` and exits 1. |
| `version` | Prints the version. |

On failure, `get` prints the reason on stdout and stderr and exits 1.

## Environment

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `GRUNTWORK_REGISTRY_HOST` | `registry.gruntwork.io` | The only registry `get` serves. |
| `GRUNTWORK_REGISTRY_ACCESS_TOKEN` | | A registry token to return as is. |
| `GRUNTWORK_OIDC_TOKEN` | | A CI OIDC token to exchange. Leave it unset in GitHub Actions, so the helper mints one. |
| `ACTIONS_ID_TOKEN_REQUEST_URL` | | Set by GitHub Actions. Must use https. Plain http works only to `localhost` or `127.0.0.1`. |
| `ACTIONS_ID_TOKEN_REQUEST_TOKEN` | | Set by GitHub Actions. |
| `GRUNTWORK_API_BASE_URL` | `https://api.prod.app.gruntwork.io/api/v1` | The token issuer. Must use https. Plain http works only to `localhost` or `127.0.0.1`. |
| `GRUNTWORK_PORTAL_URL` | `https://app.gruntwork.io` | Which portal's `terragrunt login` tokens to use. |

An empty variable counts as unset.

Customers should never set `GRUNTWORK_REGISTRY_HOST` or `GRUNTWORK_API_BASE_URL`. They point the
helper at Gruntwork's development environments, and whoever sets them decides where credentials
go. With `GRUNTWORK_API_BASE_URL` set, the helper sends your `terragrunt login` and OIDC tokens to
that host. With `GRUNTWORK_REGISTRY_HOST` set, it hands a registry token to that registry.

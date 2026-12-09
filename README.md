# docker-credential-gruntwork

The official Gruntwork credential helper for `registry.gruntwork.io`, the Gruntwork OCI registry.
OpenTofu and Terragrunt use it to authenticate when they pull modules, units and stacks from the
registry. It implements the
[Docker credential helper](https://github.com/docker/docker-credential-helpers) protocol.

## Install

With [mise](https://mise.jdx.dev), add it to your `mise.toml`:

```toml
[tool_alias]
docker-credential-gruntwork = "github:gruntwork-io/docker-credential-gruntwork"

[tools]
docker-credential-gruntwork = "0.1.1"
```

Releases include binaries for Linux (x86_64, arm64), macOS (Intel, Apple silicon) and Windows
(x86_64). To install one by hand, download it from
[Releases](https://github.com/gruntwork-io/docker-credential-gruntwork/releases), rename it to
`docker-credential-gruntwork` (`docker-credential-gruntwork.exe` on Windows), and put it on your
`PATH`. On macOS, clear a browser download's quarantine with
`xattr -d com.apple.quarantine docker-credential-gruntwork`. [SECURITY.md](SECURITY.md) explains
how to verify it.

## Set up

Add this to your OpenTofu CLI configuration: `~/.tofurc` on Linux and macOS, or
`%APPDATA%\tofu.rc` on Windows.

```hcl
oci_credentials "registry.gruntwork.io" {
  docker_credentials_helper = "gruntwork"
}
```

OpenTofu and Terragrunt both read it, and run `docker-credential-gruntwork` from your `PATH`
whenever they pull from `registry.gruntwork.io`.

### In Gruntwork Pipelines

1. Add the following to `mise.toml` in the root of your repository:

   ```toml
   [tool_alias]
   docker-credential-gruntwork = "github:gruntwork-io/docker-credential-gruntwork"

   [tools]
   docker-credential-gruntwork = "0.1.1"

   [env]
   TF_CLI_CONFIG_FILE = "{{config_root}}/.tofurc"
   ```

2. Add a `.tofurc` to the root of your repository with the following content:

   ```hcl
   oci_credentials "registry.gruntwork.io" {
     docker_credentials_helper = "gruntwork"
   }
   ```

Pipelines on GitHub and GitLab then pulls from `registry.gruntwork.io` with no further setup.

When you run Terragrunt in the repository on your machine, this `.tofurc` is used instead of your
`~/.tofurc`. Copy any other settings you need, such as `plugin_cache_dir`, into it.

## Sign in

On your machine, sign in to the Gruntwork Developer Portal with Terragrunt. As of Terragrunt 1.3,
`terragrunt login` needs `--experiment tg-login`:

```sh
terragrunt --experiment tg-login login
```

We expect a later Terragrunt release to drop the flag.

In CI, the helper works in Gruntwork Pipelines on GitHub and GitLab.

## How it works

See [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

# CredOrigin

CredOrigin (`cred-origin`) is a CLI for diagnosing supported AWS SDK for Go v2 credential resolution paths. It explains which credential source is selected, which alternatives are not selected, and why, without printing credential material.

CredOrigin is an independent open-source project and is not affiliated with or endorsed by AWS.

## Who it is for

- Developers who switch between multiple AWS profiles
- Operators diagnosing conflicts between environment variables and shared AWS files
- Anyone verifying that the effective AWS identity matches their intent

## Project status

The current release is [v0.4.0](https://github.com/k-taketani-job/cred-origin/releases/tag/v0.4.0). It adds chains of up to five `role_arn`/`source_profile` hops backed by static or IAM Identity Center / SSO credentials. The five-hop cap is a CredOrigin limit, not an AWS limit.

The previous release, [v0.3.0](https://github.com/k-taketani-job/cred-origin/releases/tag/v0.3.0), introduced one-hop AssumeRole under the former `aws-cred-trace` name.

## Supported platforms

`cred-origin` officially supports Windows, macOS, and Linux. CLI commands, status names, reasons, exit codes, and output structure are intended to remain consistent across all three platforms. Platform-specific shell behavior is not required.

## Installation

Download your platform ZIP from [GitHub Releases](https://github.com/k-taketani-job/cred-origin/releases) and extract the entire archive to keep the binary, license notices, and build information together. Run the extracted binary:

```powershell
.\cred-origin_windows_amd64.exe inspect --no-sts
```

```console
chmod +x cred-origin_darwin_arm64
./cred-origin_darwin_arm64 inspect --no-sts
```

```console
chmod +x cred-origin_linux_amd64
./cred-origin_linux_amd64 inspect --no-sts
```

With Go 1.26.12 or newer, install a specific version (recommended for reproducibility), or the latest published module version:

```console
go install github.com/k-taketani-job/cred-origin@v0.4.0
```

```console
go install github.com/k-taketani-job/cred-origin@latest
```

Compare the ZIP's SHA-256 with its entry in `checksums.txt`. Use `Get-FileHash` on Windows, `shasum -a 256 <zip>` on macOS, or `sha256sum <zip>` on Linux.

Verify the CredOrigin ZIP itself with GitHub CLI:

```console
gh attestation verify <artifact.zip> --repo k-taketani-job/cred-origin
```

## Migrating from aws-cred-trace

Switch scripts and aliases to `cred-origin` when you install a new release. The `inspect` command, flags, and output format are unchanged. For the last release under the original name, download the original binary from [v0.3.0](https://github.com/k-taketani-job/cred-origin/releases/tag/v0.3.0) or install the pinned version:

```console
go install github.com/k-taketani-job/aws-cred-trace@v0.3.0
```

Use the historical release's filenames, checksums, and provenance when verifying old binaries. See [release license information](RELEASE-LICENSES.md) before redistributing them. GitHub redirects old repository links after the rename, but the old Go path is only documented for the pinned historical version.

## Usage

```console
cred-origin inspect
cred-origin inspect --profile example-profile
cred-origin inspect --no-sts
```

Example output with `--no-sts`:

```text
CREDENTIAL_SOURCE_ANALYSIS
PROFILE_SOURCE  AWS_PROFILE
STATUS    SOURCE              TYPE                 REASON
selected  environment         static               complete static credential pair
shadowed  shared-credentials  static               environment credentials take precedence
ignored   shared-config       static               no supported static credentials

IDENTITY_VERIFICATION
STATUS   skipped
REASON   STS verification disabled
```

Credential values, profile names, and secret material are never printed. When STS verification is enabled, only the effective Account ID and ARN are added to the output. See [SPEC.md](SPEC.md).

Analysis reports a selected `assume-role` entry and a separate `source-profile` entry for the static or SSO source. Multi-hop output shows the number of AssumeRole calls needed. `--no-sts` only reads local configuration and skips credential retrieval, token refresh, and network calls.

## 30-second offline example

After installation, run this example in a POSIX shell (Bash, for example). It uses only synthetic values, a temporary configuration directory, and an isolated environment. No AWS account, login, or network request is required.

```sh
(
  set -eu
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  printf '[demo]\naws_access_key_id = synthetic-file-key\naws_secret_access_key = synthetic-file-secret\n' > "$tmp/credentials"
  printf '[profile demo]\nregion = us-east-1\n' > "$tmp/config"
  env -i PATH="$PATH" AWS_PROFILE=demo \
    AWS_ACCESS_KEY_ID=synthetic-env-key \
    AWS_SECRET_ACCESS_KEY=synthetic-env-secret \
    AWS_CONFIG_FILE="$tmp/config" \
    AWS_SHARED_CREDENTIALS_FILE="$tmp/credentials" \
    cred-origin inspect --no-sts
)
```

The report selects environment credentials and marks the shared credentials as shadowed. STS verification is skipped. These marker values are not printed by CredOrigin.

## Scope and limitations

CredOrigin complements [`aws configure list`](https://docs.aws.amazon.com/cli/latest/reference/configure/list.html), which reports effective AWS CLI settings and their sources, and [`aws sts get-caller-identity`](https://docs.aws.amazon.com/cli/latest/reference/sts/get-caller-identity.html), which verifies an effective identity. CredOrigin focuses on local credential-source decisions, including alternatives and reasons, within its supported Go v2 SDK scope. It is not a credential manager or a universal credential chain simulator.

- Supported: complete static credentials in environment variables or shared AWS files, IAM Identity Center / SSO profiles (modern and legacy), and up to five `source_profile` AssumeRole hops terminating in static or SSO credentials.
- Not supported: `credential_process`, `credential_source`, MFA-dependent role profiles, web identity, AWS login sessions, ECS task credentials, and EC2 instance metadata.
- By default, identity verification calls STS and may retrieve credentials, refresh SSO tokens or assume roles. `--no-sts` performs offline local analysis without retrieving or refreshing credentials, calling APIs, launching credential subprocesses or using metadata services.

See [SPEC.md](SPEC.md) for precedence rules and limitations. Results are scoped to supported AWS SDK for Go v2 paths, not every AWS SDK or CLI version.

## References

- [Configure the AWS SDK for Go v2](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html)
- [AWS shared config and credentials files](https://docs.aws.amazon.com/sdkref/latest/guide/file-format.html)
- [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

## Development

See [DEVELOPMENT.md](DEVELOPMENT.md) for local setup, validation commands, and contribution requirements.

## License

[MIT](LICENSE) for project-owned code. Third-party code retains its own license terms. See [release license information](RELEASE-LICENSES.md).

# Architecture

CredOrigin ships as a single Go CLI binary named `cred-origin`. Components should remain small and concrete until more than one implementation is required.

```text
Cobra command
  -> analyzer (environment + shared files + profile + candidate states)
  -> supported credential provider construction
  -> identity verifier (optional STS call + safe error classification)
  -> package-level text formatters
```

- **Command:** validates arguments, invokes the flow, and maps failures to exit codes.
- **Analyzer:** reads environment and shared files, applies the precedence in [SPEC.md](SPEC.md), and produces value-free findings. It checks the selected `source_profile` path for cycles and bounds before asking the SDK to parse the selected chain.
- **Credential construction:** builds role providers from the validated configuration using AWS SDK for Go v2. Role providers are built from the static or SSO source through the final role, with no fallback to the SDK's default provider chain.
- **Identity verifier:** optionally calls `GetCallerIdentity` and reduces failures to safe categories.
- **Formatters:** analysis and identity packages render stable English output without credential material.

Local analysis and formatting remain separate from credential construction and network verification. With `--no-sts`, execution stops after analysis. The validated chain carries sensitive configuration internally and is never passed to the formatter as output fields.

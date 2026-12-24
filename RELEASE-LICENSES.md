# Release license information

Project-owned code is MIT-licensed. The Go executable also contains Go runtime and third-party dependencies under their original terms, including Apache-2.0 and BSD-3-Clause. The MIT license does not replace those terms.

## New release packaging

Each platform ZIP includes the original executable, project LICENSE, upstream license/notice files under `third-party/`, embedded Go `BUILD-INFO.txt`, and a SHA-256 `LICENSE-MANIFEST.json`. The workflow generates these files from the actual release dependency closure for the target and checks the executable's embedded module versions against the closure. Package-level license text is retained where it differs from a module's root license. Any missing license, module replacement, or coverage mismatch stops publication. The generated ZIP and its checksum are distributed and the ZIP is attested. This checks the material present in the package/module and Go distribution; it is not a legal opinion or proof that every third-party copyright claim has been identified.

Required upstream paths and hashes are recorded in `scripts/release-license-requirements.json`, keyed by the Go toolchain or the exact linked module version. When those versions change, review the corresponding official Go distribution or Go module archive and update the recorded paths and hashes before releasing. Pull request CI builds and checks all six release ZIPs and retains them temporarily for review.

## Historical assets through v0.3.0

Versions v0.1.1, v0.1.2, v0.2.0, and v0.3.0 each published six standalone executable files and checksums without license companion documentation. Their source tags have the project's MIT license. The historical binaries, checksums, tags and attestations are not replaced by this packaging change.

A remediation for existing users is to publish a clearly linked companion for each version. Identify all six original assets by name and SHA-256, record their embedded Go toolchain and module versions, and collect the corresponding upstream notices and tagged MIT license. Include the Windows-only dependencies and preserve applicable package-specific license texts. Record the outcome of existing provenance verification separately and verify the companion's own file hashes before publication. Until the companions are independently verified and linked, the historical omission remains unresolved.

Relevant terms: [Apache-2.0 §4](https://www.apache.org/licenses/LICENSE-2.0), [Go redistribution terms](https://go.dev/LICENSE), [AWS SDK v1.47.1 license](https://github.com/aws/aws-sdk-go-v2/blob/v1.47.1/LICENSE.txt), [AWS SDK notice](https://github.com/aws/aws-sdk-go-v2/blob/v1.47.1/NOTICE.txt), [Smithy Go notice](https://github.com/aws/smithy-go/blob/v1.28.1/NOTICE), [Cobra](https://github.com/spf13/cobra/blob/v1.10.2/LICENSE.txt), [pflag](https://github.com/spf13/pflag/blob/v1.0.9/LICENSE), [mousetrap](https://github.com/inconshreveable/mousetrap/blob/v1.1.0/LICENSE).

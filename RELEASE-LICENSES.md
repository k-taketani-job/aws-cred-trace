# Release license information

Project-owned code is MIT-licensed. The Go executable also contains Go runtime and third-party dependencies under their original terms, including Apache-2.0 and BSD-3-Clause. The MIT license does not replace those terms.

## New release packaging

Each platform ZIP includes the original executable, project LICENSE, upstream license/notice files under `third-party/`, embedded Go `BUILD-INFO.txt`, and a SHA-256 `LICENSE-MANIFEST.json`. The workflow generates these files from the actual release dependency closure for the target and checks the executable's embedded module versions against the closure. Package-level license text is retained where it differs from a module's root license. Any missing license, module replacement, or coverage mismatch stops publication. The generated ZIP and its checksum are distributed and the ZIP is attested. This checks the material present in the package/module and Go distribution; it is not a legal opinion or proof that every third-party copyright claim has been identified.

## v0.3.0 historical assets

The v0.3.0 release published six standalone executable files and checksums, without license companion documentation. The source tag has the project's MIT license; standalone binaries need accompanying project and upstream license/notice texts. The historical binaries, checksums, tags and attestations are not replaced by this packaging change.

A remediation for existing users is to publish a clearly linked, version-specific license companion after verifying the original binaries' checksums and embedded dependency versions, and collecting the corresponding upstream notices and Go toolchain license files from the exact tagged build. Do not alter protected tags, silently replace artifacts, or assert that new-version notices apply to historical binaries. Until that companion is independently verified and attached, the historical omission remains unresolved.

Relevant terms: [Apache-2.0 §4](https://www.apache.org/licenses/LICENSE-2.0), [Go redistribution terms](https://go.dev/LICENSE), [AWS SDK v1.47.1 license](https://github.com/aws/aws-sdk-go-v2/blob/v1.47.1/LICENSE.txt), [AWS SDK notice](https://github.com/aws/aws-sdk-go-v2/blob/v1.47.1/NOTICE.txt), [Smithy Go notice](https://github.com/aws/smithy-go/blob/v1.28.1/NOTICE), [Cobra](https://github.com/spf13/cobra/blob/v1.10.2/LICENSE.txt), [pflag](https://github.com/spf13/pflag/blob/v1.0.9/LICENSE), [mousetrap](https://github.com/inconshreveable/mousetrap/blob/v1.1.0/LICENSE).

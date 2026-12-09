# Local artifact and lock formats

## Snapshot digest

The scanner includes regular files only, does not follow directory symlinks, limits depth to 16, files to 10,000, each file to 2,000,000 bytes, and aggregate included bytes to 100,000,000 bytes. Files above a bound are skipped and the report records a limitation. It reads no archive formats and executes no content.

For a directory scan, paths are relative to the selected directory and sorted lexically. For a single-file scan, the path component is the file name. For each included file, the digest input appends UTF-8 path bytes, a zero byte, file bytes, and a zero byte; SHA-256 of the concatenated bytes is rendered as `sha256:<lowercase hex>`. Browser path ordering is by Unicode scalar value to match UTF-8 lexical order for valid UTF-8 paths. Local filenames that cannot be represented as Unicode are lossy in the Rust report and are outside this parity guarantee.

If limits skip any files, the hash covers only files actually scanned and is not a complete tree fingerprint. Review the report limitations before using a digest.

## Scan report

`agentguard.scan.v1` includes the artifact label, digest, count of scanned files, reproducible decision (`deny` on a high or critical finding, otherwise `review`), findings with file/line/evidence, and limitations. `review` is never an approval.

## Lockfile

`agentguard.lock.v1` records the artifact label, digest, scanned file count, and scan decision. `pin` refuses to overwrite an existing lockfile. Keep the lockfile outside the directory being scanned. `verify` rescans and requires an exact digest match. A lockfile is a local integrity check, not a signed approval or safety claim.

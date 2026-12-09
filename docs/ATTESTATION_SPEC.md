# Local Ed25519 report envelopes

`agentguard.attestation.v1` wraps a scan report, its Ed25519 public key, and a signature. The signed payload is the compact `serde_json` serialization of the typed `agentguard.scan.v1` report. Field order follows the Rust report structure; changing that structure or serialization requires a new scan schema version.

`keygen` obtains entropy from the operating system, writes a 32-byte private key as hexadecimal with a trailing newline, and creates the private file as mode `0600` on Unix without overwriting existing paths. The public key is 32 bytes of hexadecimal. `sign` creates a 64-byte Ed25519 signature over the report payload. `verify-signature` requires a caller-supplied public key and uses strict verification; it also requires the envelope key to match the supplied key.

The key files are local user-managed material. This format has no certificate chain, publisher identity, key distribution, timestamp authority, transparency log, expiry, revocation, registry trust, or approval semantics. A valid signature proves that the report bytes were signed by the holder of that private key. It does not prove that the scan was complete, that its findings are correct, or that an artifact is safe.

# Protected integrity-key provider contract

## Status

The Enterprise policy crate defines the host-owned `IntegrityKeyProvider`
interface in `integrity_key_provider.rs`. Both the durable device-trust registry
and durable reservation ledger expose provider-backed constructors. New
snapshots can be authenticated and encrypted through the active purpose-scoped
key; retained previous keys remain available for verification/decryption during
a staged rotation.

The repository also contains `KeyringIntegrityKeyProvider<OsKeyringSecretStore>`
in `os_keyring_integrity_provider.rs`. It uses the `keyring` crate's native
Windows Credential Manager, macOS Keychain and persistent Linux Secret Service
backends. It provisions 64 bytes of random key material inside the OS credential
store, separates the HMAC and AEAD subkeys, uses HMAC-SHA-256 and AES-256-GCM,
zeroizes temporary key buffers, and serializes lifecycle operations with a
private inter-process lock file. It fails closed; there is no plaintext-file or
environment-variable fallback. The provider is synchronous and can block on the
platform credential service, so hosts must run it on a dedicated blocking pool.

This is an implemented OS-protected local adapter, **not** a claim of
hardware-non-exportable custody: the credential manager protects secrets at
rest, but the adapter retrieves key material into the trusted process for
cryptographic use. No production customer KMS/HSM adapter is included. The
adapter has deterministic injected-store tests and cross-platform CI coverage,
but it has not yet been validated against real customer OS credential stores
or a deployed customer-hosted service.

Both stores still retain caller-injected raw-key constructors for prototype
compatibility and tests; these are not a production custody path. Windows
anchored ledger snapshot writes remain disabled until a safe durable-rename
adapter is available; provider-backed anchored backup-recovery regression
therefore runs on Unix platforms only. Unanchored provider-backed ledger
persistence is also exercised on Windows.

## Provider boundary

The interface exposes only operations and non-secret key identifiers:

- provision key material inside the provider without returning key bytes;
- activate a previously provisioned key for one store purpose;
- create a MAC with the active key and return its identifier and tag;
- verify a stored MAC with an active or retained previous key;
- retire a non-active key after all snapshots and retained backups are migrated.

Key namespaces are separated for the device-trust registry and reservation
ledger. Provider implementations must use constant-time verification, immutable
non-reused key IDs, bounded I/O, and fail-closed outage behavior.

## Deployment options

A local installation may use an OS-protected cryptographic facility or
non-exportable TPM-backed key handle where the platform supports it. An
organisation may instead provide an authenticated KMS/HSM adapter. Cloud KMS
is not mandatory. The adapter must keep key creation, activation and retirement
inside the protected provider and enforce the host's administrator authorization
for those operations.

Do not invent a UJANI root key, derive production keys from machine identifiers,
store keys beside snapshots, or silently fall back to a software test provider.
If the configured provider is unavailable, integrity-sensitive store operations
must fail closed.

## Rotation sequence

1. Provision a new key in protected custody.
2. Activate it for the selected purpose.
3. Continue verifying snapshots and backups signed by the previous key.
4. Rewrite and verify every retained snapshot and backup with the new key.
5. Confirm retention/backup policy no longer requires the old key.
6. Retire the old key through the provider's separately authorised operation.

The provider cannot infer whether an external backup still references an old key.
The host must enforce that precondition before retirement. Never retire a key
while an unverified backup or restore point may still need it.

## Security limits

This interface does not encrypt ledger contents, provide external anti-rollback,
or establish a root of trust by itself. HMAC integrity is distinct from
confidentiality; anti-rollback still requires the separately protected,
linearizable monotonic anchor described in
`EXTERNAL-SNAPSHOT-ANCHOR-CONTRACT.md`.

The in-memory provider exists only under unit tests and uses deterministic test
material. It must never be exposed in a production build.

## Required integration work

Before this can be considered a production key-custody implementation:

- define an explicit, audited migration procedure for snapshots created by
  the legacy raw-key constructors. A provider must already retain the old key ID
  to verify those snapshots; the interface deliberately has no key-export
  operation and does not silently import caller-supplied bytes;
- extend store-level tests to cover concurrent rotation, stale writers,
  retained-backup verification, key retirement and crash recovery. Current
  tests cover sequential rotation and fail-closed startup; the ledger additionally
  exercises provider-backed anchored backup recovery;
- independently review and validate the existing `KeyringIntegrityKeyProvider`
  against real Windows Credential Manager, macOS Keychain and Linux Secret
  Service deployments, including service-account ACLs, headless startup,
  lock-file ownership, rotation and recovery; document platform-specific
  custody limits and do not describe OS-protected keys as hardware non-exportable;
- add an optional customer KMS/HSM adapter boundary and integration tests;
- test crash/power-loss behavior during key rotation and backup replacement;
- add a bounded, cancellation-aware provider-call contract or prove that each
  host confines synchronous credential-store calls to a bounded dedicated
  blocking pool with a fail-closed shutdown policy.

Provider calls are synchronous at this boundary and the current OS keyring
adapter does not expose a cancellation/deadline parameter. Each production
host must keep these calls off async executor workers. A future remote KMS/HSM
adapter must enforce strict transport deadlines, cancellation and fail-closed
outage handling internally.

Until those steps pass review and deployment testing, key custody remains
partially integrated and remote worker dispatch must remain disabled.

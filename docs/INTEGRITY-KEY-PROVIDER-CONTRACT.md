# Protected integrity-key provider contract

## Status

The Enterprise policy crate defines the provider-neutral `IntegrityKeyProvider`
interface in `integrity_key_provider.rs`. The durable device-trust registry
and reservation ledger expose provider-backed constructors. Provider-backed
snapshots use versioned authenticated-encryption envelopes and retain
purpose-scoped MAC verification during key rotation.

An in-repository OS credential-manager adapter is implemented separately in
`os_keyring_integrity_provider.rs`:

- `OsKeyringSecretStore` uses the platform credential-manager backend selected
  by the `keyring` crate (Windows Credential Manager, macOS Keychain, or Linux
  Secret Service).
- `KeyringIntegrityKeyProvider` provisions purpose-scoped key material,
  separates MAC and AEAD subkeys, uses OS randomness and AES-256-GCM, and has
  no plaintext-file or environment-variable fallback.
- A process mutex and a service-private inter-process lock serialize key
  lifecycle operations across provider instances and processes.

This is OS-protected custody at rest, **not** a claim that keys are hardware
non-exportable. The trusted service process can retrieve key material for
cryptographic operations. Do not describe this adapter as TPM/HSM custody.

The adapter's tests use an injected memory-backed `ProtectedSecretStore` to
exercise cryptographic and lifecycle behavior. They do not validate access
control, availability, user-session behavior, or recovery of a real Windows,
macOS, or Linux credential store. A headless Linux service requires a persistent
Secret Service available to its service account. Physical deployment validation
on each supported OS remains outstanding.

The provider calls are synchronous and the interface has no explicit
cancellation/deadline context. Async hosts must run them on a dedicated blocking
pool; dropping an HTTP request does not cancel an in-flight OS credential-store
operation. Hosts must reconcile uncertain provision/activate/retire outcomes
before retrying. Any future network KMS/HSM adapter must enforce its own strict
deadlines, bounded payloads and fail-closed outage behavior.

Both stores retain caller-injected raw-key constructors for prototype
compatibility and existing tests. Those constructors are not suitable for
production custody. Windows anchored ledger snapshot writes remain disabled
until a safe durable-rename adapter is available; the provider-backed anchored
backup-recovery regression therefore runs on Unix platforms only. Unanchored
provider-backed ledger persistence is exercised on Windows.

## Provider boundary

The interface exposes operations and non-secret key identifiers:

- provision key material inside the provider without returning key bytes;
- activate a previously provisioned key for one store purpose;
- create a MAC with the active key and return its identifier and tag;
- verify a stored MAC with an active or retained previous key;
- seal and open authenticated-encryption envelopes with purpose and caller
  context bound as associated data;
- retire a non-active key only after retained snapshots and backups are migrated.

Key namespaces include the device-trust registry, reservation ledger, and
operator sessions. Provider implementations must use constant-time
verification, immutable non-reused key IDs, vetted AEAD, fresh unique nonces,
and fail-closed behavior. Provision, activation and retirement must be
authorised by host administrator policy; the provider is not an operator
authorization API.

## Deployment options

A local installation may use the in-repository OS credential-manager adapter
where its platform backend is available and its service-account access controls
have been validated. An organisation may instead supply an authenticated
KMS/HSM adapter. Cloud KMS is optional and is not required for every
installation. A TPM-backed non-exportable key handle requires a separately
validated platform-specific adapter; it is not implied by the OS keyring
implementation.

Do not invent a UJANI root key, derive production keys from machine
identifiers, store keys beside snapshots, or silently fall back to a software
test provider. If the configured provider is unavailable, integrity-sensitive
store operations must fail closed.

## Rotation sequence

1. Provision a new key in protected custody.
2. Activate it for the selected purpose.
3. Continue verifying snapshots and backups signed by the previous key.
4. Rewrite and verify every retained snapshot and backup with the new key.
5. Confirm retention and backup policy no longer require the old key.
6. Retire the old key through the provider's separately authorised operation.

The provider cannot infer whether an external backup still references an old
key. The host must enforce that precondition before retirement. Never retire a
key while an unverified backup or restore point may still need it.

## Security limits

The provider boundary and OS credential-manager adapter do not provide external
anti-rollback. Restoring an older, valid encrypted snapshot remains possible
without a separately administered monotonic anchor. A hash chain or HMAC stored
beside the snapshot is not an independent anchor. The external checkpoint
contract in `CONSENT-AUDIT-ROLLBACK-ANCHOR-ADR.md` remains a design contract;
issue #356 is open and depends on the authenticated service boundary in #353.

The in-memory provider exists only under unit tests and uses deterministic test
material. It must never be exposed in a production build.

## Required integration work

Before production deployment can be approved:

- define an explicit, audited migration procedure for snapshots created by
  legacy raw-key constructors; do not silently import caller-supplied bytes;
- validate the OS credential-manager adapter against real Windows, macOS and
  Linux service-account stores, including access control, locked/unavailable
  store behavior, restart and recovery;
- extend store-level tests for concurrent rotation, stale writers,
  retained-backup verification, key retirement and crash/power-loss recovery;
- implement an optional customer KMS/HSM adapter only when an organisation
  selects one, with IAM scope, outage, deadline, retry and recovery tests;
- complete the independent monotonic-anchor integration and rollback tests
  separately from key custody;
- obtain independent security review of the adapter and persistence lifecycle.

Until these steps pass review and deployment testing, key custody remains
partially integrated and remote worker dispatch must remain disabled.

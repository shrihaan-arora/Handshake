# Handshake — Security Remediation Phase 1

**Development Repository:** `/Users/SHREEHANARORA/dev/programs/Handshake-dev`  
**Branch:** `security/phase-1-remediation` (from `main` @ `c0e543141a8b7001adfd539d58b6fb49b8de2efb`; uncommitted working tree)  
**Scope:** Phase 1 remediation of the two confirmed **HIGH**-severity findings:
1. Pairwise master PSK exposure through `PairingCompletion`
2. `TrustStore` duplicate-public-key revocation bypass

Original audit clone (`/Users/SHREEHANARORA/security-audit-skill/Handshake/target-repo`) and audit artifacts (`run-1`, `run-2-remediation-validation`) remain completely unchanged.

---

## 1. Changed-File Summary

| File | Purpose |
|---|---|
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/KeychainManager.swift` | Added `KeychainStoring` protocol and conformed `KeychainManager` to enable deterministic in-memory unit testing without touching real Keychain. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/CryptoIdentity.swift` | Updated `loadOrCreate` and `createNew` `keychain` parameter type from `KeychainManager` to `any KeychainStoring` (default `KeychainManager.shared`). |
| `Packages/HandshakeCore/Sources/HandshakeCore/Models/TrustRecord.swift` | Implemented explicit `Codable`: `init(from:)` decodes `preSharedKeyHex` if present for legacy Keychain migration; `encode(to:)` intentionally omits `preSharedKeyHex` so secrets are never serialized into JSON. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Protocol/PairingMessage.swift` | Updated `PairingCompletion.init` to strip `preSharedKeyHex = nil` from any provided `establishedTrustRecord`. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/PairingEngine.swift` | Sanitized `establishedTrustRecord` (`preSharedKeyHex = nil`) passed into `PairingCompletion` in `HostPairingSession.processConfirmation` while preserving full Keychain PSK persistence via `trustStore.addOrUpdate(trustRecord)`. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/TrustStore.swift` | Normalized public keys (`trimmingCharacters` + `lowercased()`); deduplicated by normalized `peer.publicKeyHex` in `addOrUpdate` (deleting superseded PSKs); updated `revoke(id:)` and `remove(id:)` to invalidate/delete all records and PSKs sharing the normalized public key; replaced unordered `Dictionary.values.first` with deterministic fail-closed `getRecord(publicKeyHex:)` and `isDeviceTrusted(publicKeyHex:)`; added in-memory rollback if `saveToKeychain()` or `keychain.delete(account: storageAccount)` throws; restored `removeAll()` deletion of `storageAccount`; migrated legacy inline PSKs on load. |
| `Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase1Tests.swift` | Added 9 deterministic regression tests using `InMemoryKeychainStore` and synthetic keys/secrets. |

---

## 2. Before / After Security Behavior

### A. Pairwise Master PSK Exposure through `PairingCompletion`
- **Before:** `HostPairingSession.processConfirmation` passed `TrustRecord(preSharedKeyHex: pskHex)` by value to `trustStore.addOrUpdate` (which only cleared `preSharedKeyHex` on a local copy) and embedded the unsanitized `trustRecord` into `PairingCompletion.establishedTrustRecord`. Synthesized `Codable` serialized `"preSharedKeyHex"` (64 hex chars) into plaintext TCP JSON on port `5894`.
- **After:**
  - `TrustRecord.encode(to:)` never encodes `preSharedKeyHex` (while `init(from:)` still decodes legacy Keychain records for migration).
  - `PairingCompletion.init` and `HostPairingSession.processConfirmation` explicitly nil `preSharedKeyHex` on `establishedTrustRecord`.
  - Both host and client continue deriving and persisting identical 32-byte PSKs independently in Keychain (`trustStore.addOrUpdate`).

### B. `TrustStore` Duplicate-Public-Key Revocation Bypass & `removeAll()` Behavior
- **Before:** `TrustStore` keyed records solely by per-pairing `UUID` without normalizing or deduplicating `peer.publicKeyHex`. `revoke(id:)` revoked only one UUID and deleted only one PSK, while `getRecord(publicKeyHex:)` / `isDeviceTrusted(publicKeyHex:)` returned an arbitrary entry via `Dictionary.values.first` (~50% bypass rate with two records).
- **After:**
  - Public keys are normalized (`trimmingCharacters(in: .whitespacesAndNewlines).lowercased()`) across storage, lookup, and revocation.
  - `addOrUpdate` removes superseded records for the same normalized public key and deletes their old Keychain PSKs; Keychain PSK write errors are propagated rather than swallowed with `try?`.
  - `revoke(id:)` marks **all** records sharing that normalized public key revoked and deletes **all** associated Keychain PSKs.
  - `getRecord(publicKeyHex:)`, `isDeviceTrusted(publicKeyHex:)`, and `retrievePreSharedKey(forPublicKeyHex:)` are deterministic and fail closed if any matching record is revoked.
  - `removeAll()` restores deletion of `storageAccount` from Keychain (`try keychain.delete(account: storageAccount)`) with in-memory rollback if deletion fails, followed by deleting all per-peer PSKs.
  - Legacy inline `preSharedKeyHex` values decoded during `loadFromKeychain` are migrated into dedicated Keychain accounts (`\(account).psk.\(id)`) and cleared from memory.

---

## 3. Final Test & Build Results

- **Phase 1 Security Regression Suite (`swift test --filter SecurityRemediationPhase1Tests`):**
  - **9 / 9 passed** (`0` failures in `0.007s`) using `InMemoryKeychainStore` and synthetic keys:
    1. `testPairingCompletionNeverSerializesSyntheticPSK`
    2. `testEndToEndPairingSanitizesCompletionAndPreservesLocalKeychainPSKs`
    3. `testLegacyDuplicateRecordsRevokeAllAndDeleteAllPSKs`
    4. `testAddOrUpdateDeduplicatesRepeatedPairingAndRevocationIsIdempotent`
    5. `testLegacyPartialRevocationFailsClosedOnLoad`
    6. `testPersistenceFailureRollsBackInMemoryState`
    7. `testLegacyInlinePSKMigrationAndRevocationCleanup`
    8. `testRemoveAllDeletesStorageAccountAndPSKs`
    9. `testRemoveAllFailureRollsBackInMemoryState`
- **Complete `HandshakeCore` Suite (`swift test --package-path Packages/HandshakeCore`):**
  - **169 / 170 passed**, `1` pre-existing host timing failure: `BenchmarkTests.testEndToEndLoopbackCommandLatency` (`122.38 ms` avg vs `< 50.0 ms` threshold; verified reproducible on untouched baseline `c0e5431` at `130.17 ms` avg).
- **macOS App Build (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **iOS Simulator Build (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **`git diff --check`:** Clean (`0` issues).

---

## 4. Remaining Risks

- **Deferred Scope (Phase 2+):** `CommandAcknowledgment` key pinning/commandId/freshness (`HandshakeClient.swift`, Phase 2), pre-auth SQLite audit DB pollution, pre-auth `activePairingSession` teardown, concurrent pairing race, `validateAndRecordSessionId` pre-auth eviction, `resolveSessionKey` public-key fallback, and `BLETransport` hardening remain open for subsequent phases.
- **Benchmark Threshold:** `BenchmarkTests.testEndToEndLoopbackCommandLatency` uses a hardcoded `< 50.0 ms` threshold that fails on this host both before (`130.17 ms`) and after (`122.38 ms`) Phase 1 changes.

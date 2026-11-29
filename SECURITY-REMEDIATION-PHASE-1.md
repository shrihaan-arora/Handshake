# Handshake — Security Remediation Phase 1

**Development Repository:** `/Users/SHREEHANARORA/dev/programs/Handshake-dev`  
**Branch:** `security/phase-1-remediation` (from `main` @ `c0e543141a8b7001adfd539d58b6fb49b8de2efb`)  
**Scope:** Phase 1 remediation of the two confirmed **HIGH**-severity findings and subsequent PR #1 review hardening:
1. Pairwise master PSK exposure through `PairingCompletion`
2. `TrustStore` duplicate-public-key revocation bypass
3. PR #1 review hardening: safe legacy PSK migration, strict `retrievePreSharedKey(forPeerId:)` authorization, and atomic `addOrUpdate()` PSK + record rollback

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
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/TrustStore.swift` | Normalized public keys; deduplicated by normalized `peer.publicKeyHex` in `addOrUpdate` with atomic rollback of both `records` and Keychain PSK on failure; updated `revoke(id:)` and `remove(id:)` to invalidate/delete all records and PSKs sharing the normalized public key; enforced fail-closed `getRecord(publicKeyHex:)`, `isDeviceTrusted(publicKeyHex:)`, and `retrievePreSharedKey(forPeerId:)` (returning `nil` for missing, removed, revoked, or mismatched records); restored `removeAll()` deletion of `storageAccount` with rollback; hardened `loadFromKeychain()` legacy inline PSK migration (checks existing PSK length/consistency, retains inline PSK on failure/mismatch, and blocks `saveToKeychain()` overwrite via `TrustStoreError.legacyMigrationFailed` / `.legacyPSKMismatch`). |
| `Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase1Tests.swift` | Added 13 deterministic regression tests using `InMemoryKeychainStore` and synthetic keys/secrets. |

---

## 2. Before / After Security Behavior

### A. Pairwise Master PSK Exposure through `PairingCompletion`
- **Before:** `HostPairingSession.processConfirmation` embedded an unsanitized `TrustRecord` containing `preSharedKeyHex` into `PairingCompletion.establishedTrustRecord`, which `JSONEncoder` serialized over plaintext TCP.
- **After:** `TrustRecord.encode(to:)` omits `preSharedKeyHex`, and both `PairingCompletion.init` and `HostPairingSession.processConfirmation` strip `preSharedKeyHex = nil`. Both peers derive and persist matching 32-byte PSKs independently in Keychain.

### B. `TrustStore` Duplicate-Key Revocation, Legacy Migration, PSK Retrieval, & Atomicity
- **Duplicate Keys & Revocation:** Public keys are normalized (`trimmingCharacters` + `lowercased()`). `addOrUpdate` deduplicates prior entries for the same key and deletes superseded PSKs; `revoke(id:)` and `remove(id:)` invalidate/delete all records and PSKs sharing that key; `getRecord(publicKeyHex:)` and `isDeviceTrusted(publicKeyHex:)` are deterministic and fail closed.
- **Legacy Inline PSK Migration (`loadFromKeychain`):** Never discards inline `preSharedKeyHex` before migration succeeds; verifies existing separate PSK length (32 bytes) and equality with the legacy PSK; tracks failed/mismatched migrations (`failedMigrationRecordIds`, `mismatchedLegacyRecordIds`) and refuses to overwrite `storageAccount` until migration succeeds (`TrustStoreError.legacyMigrationFailed` / `.legacyPSKMismatch`).
- **Stale PSK Retrieval (`retrievePreSharedKey(forPeerId:)`):** Returns `nil` unless an active, non-revoked `TrustRecord` exists in `records` (and no sibling record for that public key is revoked or mismatched), preventing orphaned Keychain PSK items from being returned after `remove(id:)`, duplicate cleanup, or failed deletion.
- **Atomic `addOrUpdate()`:** Captures prior PSK data before saving the new PSK and restores the prior PSK (or deletes the newly written PSK) alongside `records` if `saveToKeychain()` fails.
- **`removeAll()`:** Restores deletion of `storageAccount` from Keychain (`try keychain.delete(account: storageAccount)`) with in-memory rollback on failure, then deletes per-peer PSKs.

---

## 3. Final Test & Build Results

- **Phase 1 Security Regression Suite (`swift test --filter SecurityRemediationPhase1Tests`):**
  - **13 / 13 passed** (`0` failures in `0.010s`) using `InMemoryKeychainStore` and synthetic keys:
    1. `testPairingCompletionNeverSerializesSyntheticPSK`
    2. `testEndToEndPairingSanitizesCompletionAndPreservesLocalKeychainPSKs`
    3. `testLegacyDuplicateRecordsRevokeAllAndDeleteAllPSKs`
    4. `testAddOrUpdateDeduplicatesRepeatedPairingAndRevocationIsIdempotent`
    5. `testLegacyPartialRevocationFailsClosedOnLoad`
    6. `testPersistenceFailureRollsBackInMemoryState`
    7. `testLegacyInlinePSKMigrationAndRevocationCleanup`
    8. `testRemoveAllDeletesStorageAccountAndPSKs`
    9. `testRemoveAllFailureRollsBackInMemoryState`
    10. `testLegacyMigrationSaveFailureRetainsLegacyPSKAndBlocksOverwrite`
    11. `testLegacyMigrationMismatchedExistingPSKBlocksOverwriteAndFailsClosed`
    12. `testRetrievePreSharedKeyRejectsMissingRevokedRemovedAndDuplicateOrphanedPSKs`
    13. `testAddOrUpdateFailureRollsBackBothRecordsAndKeychainPSK`
- **Complete `HandshakeCore` Suite (`swift test --package-path Packages/HandshakeCore`):**
  - **173 / 174 passed**, `1` pre-existing host timing failure: `BenchmarkTests.testEndToEndLoopbackCommandLatency` (`124.31 ms` avg vs `< 50.0 ms` threshold; reproducible on untouched baseline `c0e5431` at `130.17 ms` avg).
- **macOS App Build (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **iOS Simulator Build (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **`git diff --check`:** Clean (`0` issues).

---

## 4. Remaining Risks

- **Deferred Scope (Phase 2+):** `CommandAcknowledgment` key pinning/commandId/freshness (`HandshakeClient.swift`, Phase 2), pre-auth SQLite audit DB pollution, pre-auth `activePairingSession` teardown, concurrent pairing race, `validateAndRecordSessionId` pre-auth eviction, `resolveSessionKey` public-key fallback, and `BLETransport` hardening remain open for subsequent phases.
- **Benchmark Threshold:** `BenchmarkTests.testEndToEndLoopbackCommandLatency` uses a hardcoded `< 50.0 ms` threshold that fails on this host both before (`130.17 ms`) and after (`124.31 ms`) Phase 1 changes.

# Handshake — Security Remediation Phase 1

**Development Repository:** `/Users/SHREEHANARORA/dev/programs/Handshake-dev`  
**Branch:** `security/phase-1-remediation` (from `main` @ `c0e543141a8b7001adfd539d58b6fb49b8de2efb`)  
**Scope:** Phase 1 remediation of the two confirmed **HIGH**-severity findings plus PR #1 security review hardening:
1. Pairwise master PSK exposure through `PairingCompletion`
2. `TrustStore` duplicate-public-key revocation bypass
3. Legacy PSK migration safety, strict `retrievePreSharedKey(forPeerId:)`, `KeychainManager.save()` update-first atomicity, explicit `TrustStore.addOrUpdate()` rollback without silent failure swallowing, and `HandshakeServer` fail-closed direct `CommandEnvelope` PSK enforcement.

Original audit clone (`/Users/SHREEHANARORA/security-audit-skill/Handshake/target-repo`) and audit artifacts (`run-1`, `run-2-remediation-validation`) remain completely unchanged.

---

## 1. Changed-File Summary

| File | Purpose |
|---|---|
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/KeychainManager.swift` | Added `KeychainStoring` protocol and conformed `KeychainManager`; replaced destructive delete-then-`SecItemAdd` in `save(data:forAccount:)` with `SecItemUpdate` first, falling back to `SecItemAdd` only on `errSecItemNotFound` and propagating all other errors. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/CryptoIdentity.swift` | Updated `loadOrCreate` and `createNew` `keychain` parameter type from `KeychainManager` to `any KeychainStoring` (default `KeychainManager.shared`). |
| `Packages/HandshakeCore/Sources/HandshakeCore/Models/TrustRecord.swift` | Implemented explicit `Codable`: `init(from:)` decodes `preSharedKeyHex` if present for legacy Keychain migration; `encode(to:)` intentionally omits `preSharedKeyHex` so secrets are never serialized into JSON. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Protocol/PairingMessage.swift` | Updated `PairingCompletion.init` to strip `preSharedKeyHex = nil` from any provided `establishedTrustRecord`. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/PairingEngine.swift` | Sanitized `establishedTrustRecord` (`preSharedKeyHex = nil`) passed into `PairingCompletion` in `HostPairingSession.processConfirmation` while preserving full Keychain PSK persistence via `trustStore.addOrUpdate(trustRecord)`. |
| `Packages/HandshakeCore/Sources/HandshakeCore/Crypto/TrustStore.swift` | Normalized public keys; deduplicated by normalized `peer.publicKeyHex` in `addOrUpdate`; distinguished `KeychainError.itemNotFound` from retrieval errors; added explicit PSK + metadata rollback propagating `TrustStoreError.rollbackFailed` and failing closed via `failedRollbackRecordIds`; updated `revoke(id:)` and `remove(id:)` to invalidate/delete all matching records and PSKs; made `getRecord(publicKeyHex:)`, `isDeviceTrusted(publicKeyHex:)`, and `retrievePreSharedKey(forPeerId:)` deterministic and fail-closed; restored `removeAll()` deletion of `storageAccount` with rollback; hardened `loadFromKeychain()` legacy inline PSK migration (`TrustStoreError.legacyMigrationFailed` / `.legacyPSKMismatch`). |
| `Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeServer.swift` | Removed `trustRecord.preSharedKeyHex` and `SecureChannel.resolveSessionKey` (`SHA256(publicKey)`) fallback on the direct `CommandEnvelope` path; now fails closed via `guard let masterPSK = await trustStore.retrievePreSharedKey(forPeerId: trustRecord.id)` and `SecureChannel.deriveDirectionalKey`. |
| `Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase1Tests.swift` | Added 17 deterministic regression tests using `InMemoryKeychainStore` (modeling `SecItemUpdate` / `SecItemAdd` / retrieval / delete errors) and synthetic keys/secrets. |

---

## 2. Final Test & Build Results

- **Phase 1 Security Regression Suite (`swift test --filter SecurityRemediationPhase1Tests`):**
  - **17 / 17 passed** (`0` failures in `0.520s`):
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
    14. `testKeychainSaveUpdateFailurePreservesExistingPSK`
    15. `testAddOrUpdateRetrievalFailureAndNewPSKInsertionFailureAndRollbackFailure`
    16. `testHandshakeServerDirectEnvelopeFailsClosedOnMissingAndMismatchedPSK`
    17. `testHandshakeServerAuthenticSessionWorksAndRevokedDeviceRejected`
- **Complete `HandshakeCore` Suite (`swift test --package-path Packages/HandshakeCore`):**
  - **177 / 178 passed**, `1` pre-existing host timing failure: `BenchmarkTests.testEndToEndLoopbackCommandLatency` (`64.55 ms` avg vs `< 50.0 ms` threshold; reproducible on untouched baseline `c0e5431` at `130.17 ms` avg).
- **macOS App Build (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **iOS Simulator Build (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build`):** **`BUILD SUCCEEDED`**
- **`git diff --check`:** Clean (`0` issues).

---

## 3. Remaining Risks

- **Deferred Scope (Phase 2+):** `CommandAcknowledgment` key pinning/commandId/freshness (`HandshakeClient.swift`, Phase 2), pre-auth SQLite audit DB pollution, pre-auth `activePairingSession` teardown, concurrent pairing race, `validateAndRecordSessionId` pre-auth eviction, `HandshakeClient`/`BLETransport` hardening remain open for subsequent phases.
- **Benchmark Threshold:** `BenchmarkTests.testEndToEndLoopbackCommandLatency` uses a hardcoded `< 50.0 ms` threshold that fails on this host both before (`130.17 ms`) and after (`64.55 ms`) Phase 1 changes.

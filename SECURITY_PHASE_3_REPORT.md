# Handshake — Security Phase 3 Report

**Branch:** `security/phase-2-hardening`
**Base Commit (`HEAD`):** `0fd5a31ad179b751423a45f30618b6527923f907`
**Prior Reports:** `~/security-audit-skill/Handshake/run-1/REPORT.md`, `SECURITY-REMEDIATION-PHASE-1.md`, `SECURITY_PHASE_2_REPORT.md`

---

## 1. Executive Summary

Phase 3 independently verified all Phase 2 fixes, closed two additional transport/cancellation gaps found during review, introduced a safe idempotent verify-before-delete Keychain migration helper (`KeychainMigration`) without disrupting existing macOS login-Keychain pairings, hardened SQLite WAL/SHM sidecar permissions (`0o600`) and symlink rejection in `DatabaseManager`, and enforced finite-expiry validation in `PairingInvitation`. All **267/267** `HandshakeCore` tests and both `Handshake-macOS` and `Handshake-iOS` Simulator builds passed after the final edit.

---

## 2. Phase 2 Independent Review

- **TCP Acknowledgment Verification (`HandshakeClient.swift`):** Both `HandshakeClient.sendCommand` and `CommandSession.sendCommand` enforce `HandshakeClient.verifyAcknowledgment` (pinned host key, `commandId`, `HandshakeTime.isTimestampValid`, ECDSA signature) and `15.0s` receive timeout. **Gap found & fixed:** `HandshakeClient` `establishSession` `SessionResponse` receive at line 454 had no `timeoutSeconds` (now `15.0s`).
- **Server Hardening (`HandshakeServer.swift`, `PairingEngine.swift`):** Pre-auth DB writes removed (`logToCommandDB: false` default); `HostPairingSession.hasActiveRequest` prevents concurrent `PairingRequest` overwrites; `requestValidated` prevents invalid requests from clearing `activePairingSession`; `validateAndRecordSessionId` runs post-auth; `maxConcurrentConnections = 32` and `stop()` cleanup enforced.
- **`NetworkFraming.TimeoutGate` (`NetworkFraming.swift`):** Single-resume `TimeoutGate` verified. **Gap found & fixed:** Added `withTaskCancellationHandler` so Swift `Task` cancellation immediately cancels `NWConnection` and resumes with `CancellationError`.
- **BLE (`BLETransport.swift`):** Verified recipient pinning (`expectedRecipientPublicKeyHex`), PSK requirement, `CommandAcknowledgment` pinning, and post-auth `validateAndRecordSessionId`.

---

## 3. Original Cloudflare Audit (`run-1`) Reconciliation

| # | `run-1` Finding | Classification | Evidence |
|---|---|---|---|
| 1 | Pre-auth audit DB pollution (`command_logs` / `pairing_events`) | **FIXED** | `HandshakeServer.swift` (`logToCommandDB: false`, post-validation `pairingEventRepository`) |
| 2 | `SecureChannel.open` missing `recipientPublicKeyHex` | **FIXED** | `SecureChannel.swift:208,238`; `BLETransport.swift:741` |
| 3 | `BLETransport` public-key-derived session key | **FIXED** | `BLETransport.swift:674` (`retrievePreSharedKey`) |
| 4 | Master PSK leaked in `PairingCompletion` | **FIXED** | `PairingMessage.swift`, `PairingEngine.swift`, `TrustRecord.swift` |
| 5 | `HandshakeClient` unpinned `CommandAcknowledgment` / unbound `commandId` | **FIXED** | `HandshakeClient.swift` (`verifyAcknowledgment`) |
| 6 | `TrustStore` UUID-keyed duplicate-key revocation bypass | **FIXED** | `TrustStore.swift` |
| 7 | Direct `CommandEnvelope` public-key fallback | **FIXED** | `HandshakeServer.swift` |
| 8 | Pre-auth `SessionInitiation` replay-cache eviction | **FIXED** | `HandshakeServer.swift`, `BLETransport.swift` |
| 9 | Unauthenticated `PairingRequest` destroys `activePairingSession` | **FIXED** | `HandshakeServer.swift` (`requestValidated`) |
| 10 | `HostPairingSession` concurrent `PairingRequest` overwrite | **FIXED** | `PairingEngine.swift` (`hasActiveRequest`) |
| 11 | Hanging `NetworkFraming.receive(timeoutSeconds:)` & unbounded connections | **FIXED** | `NetworkFraming.swift`, `HandshakeServer.swift` |
| 12 | `BLECentralClient` unverified `CommandAcknowledgment` | **FIXED** | `BLETransport.swift:1757-1774` |
| 13 | `BLECentralClient` `inboundAckData` unbounded / disconnect race | **FIXED** | `BLEPacketFraming.swift` |
| 14 | `BLEPeripheralHost` uncapped shared `inboundBuffer` | **FIXED** | `BLEPacketFraming.swift`, `BLETransport.swift` |

---

## 4. Keychain Security & Safe Migration Design

- **Current Behavior (`KeychainManager.swift`):** `KeychainManager.shared` uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` without `kSecUseDataProtectionKeychain: true` on macOS, storing existing paired PSKs (such as physical iPhone record `38ACF26A`) in the login Keychain under `service = "com.handshake.security"`.
- **Why Blindly Enabling `kSecUseDataProtectionKeychain` Is Unsafe:** On macOS, `kSecUseDataProtectionKeychain: true` isolates queries from the legacy login Keychain and requires `keychain-access-groups` / provisioning entitlements (otherwise returning `errSecMissingEntitlement` `-34018`). Enabling it blindly would break existing user pairings.
- **Phase 3 Implementation (`KeychainManager.swift`):**
  - Added opt-in `useDataProtectionKeychain: Bool = false` initializer parameter (default `false` to preserve compatibility).
  - Added `KeychainMigration.migrateAccount(account:from:to:deleteSourceOnSuccess:)` which checks destination existence (idempotent), reads source, writes destination, verifies byte-for-byte (`verifiedData == sourceData`), and deletes source **only** if `deleteSourceOnSuccess == true` and verification passes. Never logs secrets.
- **Status:** **PARTIALLY FIXED / NEEDS PHYSICAL VALIDATION** (preparatory migration engine implemented and unit-tested; live macOS Data Protection Keychain activation deferred until signed entitlement migration is tested on physical hardware).

---

## 5. SQLite WAL/SHM Permission Hardening

- **Changes (`DatabaseManager.swift`):**
  - Added `rejectSymlink(atPath:)` before opening or chmodding the parent directory, `.sqlite`, `-wal`, and `-shm` files.
  - Added `enforceRestrictivePermissions()` setting `0o700` on the parent directory and `0o600` on `.sqlite`, `-wal`, and `-shm` sidecar files without breaking SQLite locking.
  - Called `enforceRestrictivePermissions()` in both `openDatabase()` (after `DatabaseMigrationManager.migrate`) and `close()`.
- **Status:** **FIXED** (verified by `testSQLiteParentDirectoryAndWALSHMPermissionsAndReopen`).

---

## 6. Additional Findings & Fixes

- **Low — `PairingInvitation` non-finite `exp` (`PairingInvitation.swift`):** Added `expEpoch.isFinite` guard alongside `expEpoch > 0` (**FIXED**).
- **Low — `HandshakeClient` `establishSession` unbounded `SessionResponse` receive (`HandshakeClient.swift`):** Added `timeoutSeconds: 15.0` (**FIXED**).
- **Low — `NetworkFraming.receive(timeoutSeconds:)` Swift `Task` cancellation (`NetworkFraming.swift`):** Added `withTaskCancellationHandler` (**FIXED**).

---

## 7. Files Changed (Phase 2 + Phase 3 Combined on `security/phase-2-hardening`)

- [KeychainManager.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Crypto/KeychainManager.swift)
- [DatabaseManager.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Database/DatabaseManager.swift)
- [PairingInvitation.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Models/PairingInvitation.swift)
- [PairingEngine.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Crypto/PairingEngine.swift)
- [HandshakeClient.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift)
- [HandshakeServer.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeServer.swift)
- [NetworkFraming.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift)
- [BLETransport.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/BLETransport.swift)
- [SecurityRemediationPhase2Tests.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase2Tests.swift) *(new)*
- [SecurityRemediationPhase3Tests.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase3Tests.swift) *(new)*
- [SECURITY_PHASE_2_REPORT.md](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/SECURITY_PHASE_2_REPORT.md) *(new)*
- [SECURITY_PHASE_3_REPORT.md](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/SECURITY_PHASE_3_REPORT.md) *(new)*

---

## 8. Test & Build Results

- **Complete `HandshakeCore` Suite (`swift test --package-path Packages/HandshakeCore`):** **267 / 267 passed**, **0 failures** (`100.307s`), including `SecurityRemediationPhase1Tests`, `SecurityRemediationPhase2Tests`, `SecurityRemediationPhase3Tests` (4/4), `BLETransportTests`, `KeyboardFeatureTests`, and `V1Phase1IntegrationTests`.
- **`Handshake-macOS` (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' build`):** **BUILD SUCCEEDED**
- **`Handshake-iOS` (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' build`):** **BUILD SUCCEEDED**

---

## 9. Physical-Device Validation Requirements & Remaining Risks

- **Needs Physical Validation:** Live iPhone-to-Mac QR pairing, Sleep Mac, Remote Keyboard, Volume/Brightness controls over Wi-Fi and CoreBluetooth, and any future `kSecUseDataProtectionKeychain` migration on signed Mac + iPhone hardware.
- **Remaining Risks:** Legacy macOS login Keychain storage remains active by default until a signed Data Protection Keychain migration is scheduled; SQLite WAL/SHM files created during mid-session writes before `close()` rely on the `0o700` parent directory until `enforceRestrictivePermissions()` runs on `openDatabase()`/`close()`.

# Handshake — Security Phase 2 Hardening Report

**Branch:** `security/phase-2-hardening` (branched from `integration/v1-plus-phase1` @ `0fd5a31`)
**Scope:** Independent reconciliation of all 14 findings from `~/security-audit-skill/Handshake/run-1/` plus full audit of TCP, pre-auth server, Keychain, cryptographic/pairing, input validation, and dependency/configuration surfaces.

---

## 1. Executive Summary

All 14 original `run-1` findings (3 confirmed + 11 `needs_validation`) were reconciled against the integrated `integration/v1-plus-phase1` (`0fd5a31`) codebase. Seven were already remediated in Phase 1 or during BLE/V1 integration; five remained open (including `High`-severity unpinned TCP `CommandAcknowledgment` verification and four `Medium`-severity pre-authentication server/framing gaps). All five confirmed Phase 2 vulnerabilities were reproduced with failing tests, fixed cleanly without altering Keychain items, pairing state, signing, or cryptographic primitives, and verified with the complete `HandshakeCore` test suite and both macOS and iOS Simulator builds.

---

## 2. Threat Model

- **Network Adversary (LAN / Wi-Fi):** Can reach TCP port `5894`, inject forged/replayed/malformed frames, hold silent sockets open, or flood pre-authentication `PairingRequest` and `SessionInitiation` messages.
- **Proximity Adversary (BLE):** Within 2.4 GHz CoreBluetooth range; can spoof centrals/peripherals, replay captured GATT frames, or flood `SessionInitiation` packets.
- **Trust Assumptions:** Apple `CryptoKit` (P-256 ECDH/ECDSA, AES-256-GCM, HKDF-SHA256) and `Security.framework` Keychain are trusted. Paired devices hold a 256-bit `masterPSK` in Keychain and pinned `TrustRecord`s.

---

## 3. Reconciliation of `run-1` Audit Findings

| # | Original `run-1` Finding | Prior Status | Current Status (Pre-Fix → Post-Fix) | Evidence |
|---|---|---|---|---|
| 1 | `handshake-server-preauth-audit-db-pollution` | Confirmed (`Medium`) | **STILL OPEN → FIXED** | `HandshakeServer.swift` (`sendRejection` `logToCommandDB`, pre-auth `pairingEventRepository?.insert` removed) |
| 2 | `secure-channel-ble-cross-host-replay-missing-recipient` | Confirmed (`Medium`) | **FIXED** (prior integration) | `SecureChannel.swift:208,238`; `BLETransport.swift:741` |
| 3 | `ble-transport-public-key-derived-session-key` | Confirmed (`Low`) | **FIXED** (prior integration) | `BLETransport.swift:674` (`trustStore.retrievePreSharedKey`) |
| 4 | Master PSK leaked in `PairingCompletion.establishedTrustRecord` | `needs_validation` | **FIXED** (Phase 1) | `PairingMessage.swift`, `PairingEngine.swift`, `TrustRecord.swift` |
| 5 | `HandshakeClient` unpinned `CommandAcknowledgment` / unbound `commandId` | `needs_validation` | **STILL OPEN → FIXED** (`High`) | `HandshakeClient.swift` (`verifyAcknowledgment`, `timeoutSeconds: 15.0`) |
| 6 | `TrustStore` UUID-keyed duplicate-key revocation bypass | `needs_validation` | **FIXED** (Phase 1) | `TrustStore.swift` (normalized `publicKeyHex` dedup + revocation) |
| 7 | Direct `CommandEnvelope` falls back to `SHA256(publicKey)` | `needs_validation` | **FIXED** (Phase 1) | `HandshakeServer.swift` (fail-closed `retrievePreSharedKey`) |
| 8 | Pre-auth `SessionInitiation` replay-cache eviction | `needs_validation` | **STILL OPEN → FIXED** (`Medium`) | `HandshakeServer.swift`, `BLETransport.swift` (moved `validateAndRecordSessionId` post-auth) |
| 9 | Unauthenticated `PairingRequest` destroys `activePairingSession` | `needs_validation` | **STILL OPEN → FIXED** (`Medium`) | `HandshakeServer.swift` (`requestValidated` gate) |
| 10 | `HostPairingSession` concurrent `PairingRequest` overwrite | `needs_validation` | **STILL OPEN → FIXED** (`Medium`) | `PairingEngine.swift` (`hasActiveRequest` guard) |
| 11 | Broken `NetworkFraming.receive(timeoutSeconds:)` & unbounded server connections | `needs_validation` | **STILL OPEN → FIXED** (`Medium`) | `NetworkFraming.swift` (cancelling timeout gate), `HandshakeServer.swift` (`maxConcurrentConnections = 32`, `stop()` cleanup) |
| 12 | `BLECentralClient` accepts unverified `CommandAcknowledgment` | `needs_validation` | **FIXED** (prior integration) | `BLETransport.swift:1757-1774` |
| 13 | `BLECentralClient` `inboundAckData` unbounded / disconnect race | `needs_validation` | **FIXED** (prior integration) | `BLEPacketFraming.swift` (64 KB `maximumPayloadLength`, `Reassembler` lock) |
| 14 | `BLEPeripheralHost` uncapped shared `inboundBuffer` | `needs_validation` | **FIXED** (prior integration) | `BLEPacketFraming.swift` + `BLETransport.swift` (`activeReassemblyCentralId`, timeout reset) |

---

## 4. Confirmed Phase 2 Vulnerabilities Fixed

1. **High — TCP `CommandAcknowledgment` Unpinned Key, Unbound `commandId`, and Missing Freshness (`HandshakeClient.swift`):**
   - *Before:* Both `HandshakeClient.sendCommand` and `CommandSession.sendCommand` verified `ack.signatureHex` against the wire-supplied `ack.hostIdentity.publicKeyHex`, skipped `ack.commandId == commandMessage.id`, skipped `HandshakeTime.isTimestampValid(ack.timestampMilliseconds)`, and had no receive timeout.
   - *Fix:* Added `HandshakeClient.verifyAcknowledgment(_:expectedCommandId:expectedHostPublicKeyHex:)` enforcing all four checks and `timeoutSeconds: 15.0` on `NetworkFraming.receive`.
2. **Medium — Pre-Authentication Audit DB Pollution (`HandshakeServer.swift`):**
   - *Before:* Unauthenticated `PairingRequest` and `SessionInitiation` rejections wrote attacker-supplied `peerDeviceId`/`peerDeviceName` into `pairing_events` and `command_logs`.
   - *Fix:* Added `logToCommandDB: Bool = false` to `sendRejection(...)` and removed pre-auth `pairingEventRepository?.insert` calls before `hostSession.processRequest` succeeds.
3. **Medium — Unauthenticated `PairingRequest` Session Teardown & Concurrent Overwrite (`HandshakeServer.swift`, `PairingEngine.swift`):**
   - *Before:* Any invalid `PairingRequest` threw into `catch` and cleared `activePairingSession = nil`; `HostPairingSession.processRequest` allowed concurrent requests to overwrite `clientIdentity`/`derivedSAS`.
   - *Fix:* Added `hasActiveRequest` guard in `HostPairingSession.processRequest` and `requestValidated` gate in `HandshakeServer`.
4. **Medium — Pre-Authentication `SessionInitiation` Replay-Cache Eviction (`HandshakeServer.swift`, `BLETransport.swift`):**
   - *Before:* `validateAndRecordSessionId(sessionInit.id)` ran before `TrustStore` lookup and ECDSA verification, allowing 1,000+ unauthenticated frames to evict valid session IDs.
   - *Fix:* Moved `validateAndRecordSessionId` after `TrustStore` active/non-revoked check, `CryptoIdentity.verify`, and `retrievePreSharedKey`.
5. **Medium — Hanging `NetworkFraming.receive(timeoutSeconds:)` & Unbounded Server Sockets (`NetworkFraming.swift`, `HandshakeServer.swift`):**
   - *Before:* `withThrowingTaskGroup` did not cancel `NWConnection` on timeout, hanging indefinitely on silent sockets; `HandshakeServer` had no connection cap or cleanup in `stop()`.
   - *Fix:* Replaced with a single-resume `TimeoutGate` + `connection.cancel()`, capped `HandshakeServer` at `maxConcurrentConnections = 32` with `30.0s` pre-auth read timeout, and cancelled all active connections in `stop()`.

---

## 5. Keychain, Dependency, and Configuration Audit

- **Dependencies (`Package.swift`):** Zero third-party dependencies; uses only Apple-native `Foundation`, `CryptoKit`, `Security`, `Network`, `CoreBluetooth`, `AppKit`/`CoreGraphics`.
- **Keychain (`KeychainManager.swift`):** Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` without `kSecUseDataProtectionKeychain: true`. **Intentionally preserved** because existing paired Mac PSKs (`38ACF26A`) reside in the legacy macOS Keychain under `com.handshake.security`; enabling `kSecUseDataProtectionKeychain` without a live migration would break existing user pairings.
- **macOS Entitlements (`Handshake-macOS.entitlements`):** `com.apple.security.app-sandbox` is `false` (required for `CGEvent.post(tap: .cghidEventTap)` Accessibility keyboard/media injection); network client/server and Bluetooth are enabled.
- **Logging:** `[SecureDiag]` and `[BLEPerf]` logs print only truncated IDs, boolean `hasMasterPSK`, lengths, and timings—never PSKs, private keys, or typed text.

---

## 6. Files Changed

- [HandshakeClient.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift)
- [HandshakeServer.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeServer.swift)
- [NetworkFraming.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift)
- [PairingEngine.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Crypto/PairingEngine.swift)
- [BLETransport.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/BLETransport.swift)
- [SecurityRemediationPhase2Tests.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase2Tests.swift) *(new)*
- [SECURITY_PHASE_2_REPORT.md](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/SECURITY_PHASE_2_REPORT.md) *(new)*

---

## 7. Verification, Remaining Risks & Next Steps

- **Tests:** `SecurityRemediationPhase2Tests` (5/5 passed after fixes; all 5 reproduced failures prior to fixes). Complete `HandshakeCore` suite and both macOS / iOS Simulator builds executed after final edits (see command results in final response).
- **Physical-Device Validation Required:** Live iPhone-to-Mac BLE/Wi-Fi pairing, Sleep Mac, Remote Keyboard, and Volume/Brightness over physical hardware remain unverified in this automated run.
- **Remaining Risks / Next Phase:**
  - `DatabaseManager` SQLite WAL/SHM sidecars rely on process umask rather than explicit `0o600` chmod.
  - `KeychainManager` Data Protection Keychain migration can be evaluated in a future major release with an explicit legacy-to-Data-Protection migration path.

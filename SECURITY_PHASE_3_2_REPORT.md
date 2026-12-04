# Handshake — Phase 3.2 Approved Security Remediation Report

**Repository:** `/Users/SHREEHANARORA/dev/programs/hello-v1-stable`
**Branch:** `security/phase-2-hardening`
**Base Commit (`HEAD`):** `0fd5a31ad179b751423a45f30618b6527923f907`
**Prior Audit:** `SECURITY_PHASE_3_1_AUDIT.md`

---

## 1. Approved Remediations Implemented

### Finding 1 — Unverified Rejection `CommandAcknowledgment` in `HandshakeClient.establishSession` (Medium → **FIXED**)
- **File:** `Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift` (`establishSession`)
- **Remediation:** Before throwing `ClientError.commandRejected(reason)` on a decoded `CommandAcknowledgment` during `SessionInitiation`, `establishSession` now calls `Self.verifyAcknowledgment(ack, expectedCommandId: sessionId, expectedHostPublicKeyHex: trustedHostPublicKeyHex)` (verifying pinned host key, `commandId == sessionId`, `HandshakeTime.isTimestampValid`, and ECDSA signature).
- **Behavior:**
  - Unverified/unsigned/wrong-host/wrong-sessionId rejections throw `ClientError.connectionFailed("Unverified session rejection from untrusted peer")`, preserving automatic BLE fallback in `executeCommandWithFallback` and preserving `cachedMasterPSK` + `ReliableKeyboardQueue` in `DashboardViewModel`.
  - Legitimate host-signed rejections continue to throw `ClientError.commandRejected(reason)`.

### Finding 3 — Missing Task Cancellation Propagation When `timeoutSeconds == nil` (Low → **FIXED**)
- **File:** `Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift` (`receive(from:timeoutSeconds:)`)
- **Remediation:** Unified `timeoutSeconds == nil` and `timeoutSeconds > 0` through the single-resume `TimeoutGate` + `withTaskCancellationHandler` path, scheduling the `DispatchWorkItem` timer only when `timeoutSeconds > 0`. Cancelling a calling `Task` with `timeoutSeconds == nil` now immediately cancels `NWConnection` and resumes with `CancellationError`.

### Preserved Unchanged (Per Explicit Scope Restriction)
- `KeychainManager.swift` / `KeychainMigration` and `DatabaseManager.swift` were NOT modified in Phase 3.2.

---

## 2. New Regression Tests Added (`SecurityRemediationPhase3Tests.swift`)

1. `testNetworkFramingReceiveNilTimeoutRespectsSwiftTaskCancellation`: Verifies `Task` cancellation with `timeoutSeconds: nil` cancels promptly (`< 1.5s`) instead of hanging.
2. `testCommandSessionRejectsInvalidSigWrongHostWrongCommandIdAndStaleTimestamp`: Exercises `CommandSession.sendCommand` over loopback TCP against invalid signature, wrong host identity, wrong `commandId`, and stale timestamp (`-120s`).
3. `testEstablishSessionRejectsUnverifiedRejectionAckAndAcceptsAuthenticatedRejection`: Verifies `HandshakeClient.sendCommand` rejects unsigned, wrong-host-signed, and wrong-sessionId rejection acks with `.connectionFailed` (preserving BLE fallback) while accepting valid host-signed rejections as `.commandRejected`.
4. `testHandshakeServerEnforcesConnectionCapOf32AndStopCancelsActiveConnections`: Opens 32 concurrent TCP connections to `HandshakeServer`, verifies the 33rd is closed promptly, and verifies `server.stop()` cancels active connections.
5. `testTCPSessionInitiationFloodDoesNotEvictValidSessionIdOrPolluteAuditDB`: Establishes valid session `S1` over TCP, floods 1,050 invalid `SessionInitiation` frames, verifies replaying `S1` is still rejected as replayed, and verifies `command_logs` contains zero unauthenticated attacker records.

---

## 3. Full Test & Build Results

- **Complete `HandshakeCore` Suite (`swift test --package-path Packages/HandshakeCore`):** **272 / 272 passed**, **0 failures** (`129.524s`)
  - `BLETransportTests`: **15 / 15** passed
  - `SecurityRemediationPhase1Tests`: **33 / 33** passed
  - `SecurityRemediationPhase2Tests`: **5 / 5** passed
  - `SecurityRemediationPhase3Tests`: **9 / 9** passed
  - `V1Phase1IntegrationTests`: **7 / 7** passed
- **`Handshake-macOS` (`xcodebuild -scheme Handshake-macOS -destination 'platform=macOS' build`):** **BUILD SUCCEEDED**
- **`Handshake-iOS` (`xcodebuild -scheme Handshake-iOS -destination 'generic/platform=iOS Simulator' build`):** **BUILD SUCCEEDED**
- **`git diff --check`:** Clean (`DIFF_CHECK_OK`).

---

## 4. Remaining Risks & Physical-Device Validation

- **Remaining Risks (Deferred by Scope):**
  - `DatabaseManager` mid-session WAL/SHM sidecar creation after checkpoint/truncate relies on the `0o700` parent directory until `close()`/`enforceRestrictivePermissions()`.
  - `KeychainManager` keeps `useDataProtectionKeychain: false` default on macOS until a signed Data Protection Keychain migration is validated on physical hardware.
- **Physical-Device Validation Required:** Live iPhone-to-Mac QR pairing, Sleep Mac, Wi-Fi/BLE Remote Keyboard, and Volume/Brightness controls on physical hardware.

---

## 5. Exact Files Changed (Phase 3.2 Only)

- [HandshakeClient.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/HandshakeClient.swift)
- [NetworkFraming.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Sources/HandshakeCore/Network/NetworkFraming.swift)
- [SecurityRemediationPhase3Tests.swift](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/Packages/HandshakeCore/Tests/HandshakeCoreTests/SecurityRemediationPhase3Tests.swift)
- [SECURITY_PHASE_3_2_REPORT.md](file:///Users/SHREEHANARORA/dev/programs/hello-v1-stable/SECURITY_PHASE_3_2_REPORT.md) *(new)*

import Foundation
import CryptoKit

/// End-to-end authenticated encryption and decryption channel for command messages.
/// Combines AES-256-GCM authenticated encryption with P-256 ECDSA digital signatures
/// and monotonic sequence-number replay protection.
public enum SecureChannel {

    public static let maximumPayloadSizeBytes: Int = 65_536 // 64 KB maximum envelope size

    public enum ChannelError: Error, LocalizedError, Equatable {
        case oversizedPayload(Int)
        case replayDetected(UInt64)
        case clockSkewExceeded(Int64)
        case signatureVerificationFailed
        case decryptionFailed
        case payloadExpired
        case encodingFailed
        case decodingFailed
        case missingPreSharedKey
        case recipientMismatch

        public var errorDescription: String? {
            switch self {
            case .oversizedPayload(let size):
                return "Payload size of \(size) bytes exceeds the maximum 64 KB limit."
            case .replayDetected(let seq):
                return "Replay attack detected: sequence number \(seq) rejected."
            case .clockSkewExceeded(let skew):
                return "Packet timestamp skew exceeds allowed threshold (\(skew) ms)."
            case .signatureVerificationFailed:
                return "Digital signature verification over the command envelope failed."
            case .decryptionFailed:
                return "AEAD decryption failed: ciphertext corrupted or authentication tag mismatch."
            case .payloadExpired:
                return "Command validity window expired."
            case .encodingFailed:
                return "Failed to serialize command message."
            case .decodingFailed:
                return "Failed to deserialize decrypted command payload."
            case .missingPreSharedKey:
                return "Pre-shared key is missing or invalid. Secure session key derivation failed."
            case .recipientMismatch:
                return "Command envelope recipient identity does not match this host."
            }
        }
    }

    // MARK: - Directional Session Keys

    public enum DirectionalRole: Sendable {
        case clientToHost
        case hostToClient
    }

    /// Derives directional session keys from a 256-bit pre-shared master key.
    public static func deriveDirectionalKey(
        from psk: SymmetricKey,
        role: DirectionalRole
    ) -> SymmetricKey {
        let roleInfo: String
        switch role {
        case .clientToHost:
            roleInfo = "Handshake-v1-Directional-ClientToHost"
        case .hostToClient:
            roleInfo = "Handshake-v1-Directional-HostToClient"
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: psk,
            salt: "Handshake-Session-Salt-v1".data(using: .utf8)!,
            info: roleInfo.data(using: .utf8)!,
            outputByteCount: 32
        )
    }

    /// Resolves session key: if preSharedKeyHex is present and valid 32 bytes (256 bits), derives directional key;
    /// otherwise fails closed and throws ChannelError.missingPreSharedKey.
    /// Public keys or unauthenticated parameters are NEVER used as secret key material.
    public static func resolveSessionKey(
        preSharedKeyHex: String?,
        role: DirectionalRole
    ) throws -> SymmetricKey {
        guard let pskHex = preSharedKeyHex,
              let pskData = Data(hexString: pskHex),
              pskData.count == 32 else {
            throw ChannelError.missingPreSharedKey
        }
        return deriveDirectionalKey(from: SymmetricKey(data: pskData), role: role)
    }

    // MARK: - Deterministic Nonce Construction

    /// Constructs a deterministic 12-byte (96-bit) AES-GCM nonce:
    /// - 4 bytes: Session salt prefix (derived from the fresh session transcript).
    /// - 8 bytes: Monotonically increasing sequence number in big-endian format.
    ///
    /// Mathematical Guarantee:
    /// Because sequence numbers cannot wrap or repeat within a session key, every nonce under
    /// that session key is strictly unique. Because fresh ephemeral ECDH keys are established
    /// per connection, separate sessions never reuse keys, preventing cross-session collisions.
    public static func makeDeterministicNonce(
        salt: Data,
        sequenceNumber: UInt64
    ) -> AES.GCM.Nonce {
        var nonceData = Data()
        if salt.count >= 4 {
            nonceData.append(salt.prefix(4))
        } else {
            nonceData.append(salt)
            nonceData.append(contentsOf: repeatElement(0, count: 4 - nonceData.count))
        }
        var seqBigEndian = sequenceNumber.bigEndian
        withUnsafeBytes(of: &seqBigEndian) { nonceData.append(contentsOf: $0) }
        return try! AES.GCM.Nonce(data: nonceData)
    }

    // MARK: - Encryption / Sealing

    /// Encrypts and cryptographically signs a `CommandMessage` into a zero-trust `CommandEnvelope`.
    public static func seal(
        message: CommandMessage,
        sequenceNumber: UInt64,
        senderIdentity: CryptoIdentity,
        recipientPublicKeyHex: String,
        sessionKey: SymmetricKey,
        nonceSalt: Data? = nil,
        referenceTime: Date = Date()
    ) throws -> CommandEnvelope {
        let messageData = try JSONEncoder().encode(message)
        guard messageData.count <= maximumPayloadSizeBytes else {
            throw ChannelError.oversizedPayload(messageData.count)
        }

        let envelopeId = UUID()
        let timestampMs = Int64(referenceTime.timeIntervalSince1970 * 1000)

        // 12-byte AES-GCM nonce: deterministic if nonceSalt is provided; CSPRNG random fallback otherwise
        let nonce: AES.GCM.Nonce
        if let salt = nonceSalt {
            nonce = makeDeterministicNonce(salt: salt, sequenceNumber: sequenceNumber)
        } else {
            nonce = AES.GCM.Nonce()
        }
        let nonceData = Data(nonce)

        // Build envelope with placeholder tag and signature to construct canonical AAD
        let envelopePlaceholder = CommandEnvelope(
            version: 1,
            id: envelopeId,
            senderPublicKeyHex: senderIdentity.identity.publicKeyHex,
            recipientPublicKeyHex: recipientPublicKeyHex,
            sequenceNumber: sequenceNumber,
            timestampMilliseconds: timestampMs,
            nonceHex: nonceData.hexString,
            ciphertextHex: "",
            authTagHex: "",
            signatureHex: ""
        )
        let aad = envelopePlaceholder.associatedDataPayload

        // AEAD encryption
        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.seal(
                messageData,
                using: sessionKey,
                nonce: nonce,
                authenticating: aad
            )
        } catch {
            throw ChannelError.encodingFailed
        }

        let ciphertextData = sealedBox.ciphertext
        let authTagData = sealedBox.tag

        print("[SecureDiag][Seal] envelopeId=\(envelopeId.uuidString.prefix(8)) seq=\(sequenceNumber) nonceLen=\(nonceData.count)B(hex) aadLen=\(aad.count)B ctLen=\(ciphertextData.count)B tagLen=\(authTagData.count)B deterministicNonce=\(nonceSalt != nil)")

        // Digital signature over SHA-256 of (AAD || Ciphertext || AuthTag)
        var signableBuffer = aad
        signableBuffer.append(ciphertextData)
        signableBuffer.append(authTagData)

        let signature = try senderIdentity.sign(data: signableBuffer)

        return CommandEnvelope(
            version: 1,
            id: envelopeId,
            senderPublicKeyHex: senderIdentity.identity.publicKeyHex,
            recipientPublicKeyHex: recipientPublicKeyHex,
            sequenceNumber: sequenceNumber,
            timestampMilliseconds: timestampMs,
            nonceHex: nonceData.hexString,
            ciphertextHex: ciphertextData.hexString,
            authTagHex: authTagData.hexString,
            signatureHex: signature.hexString
        )
    }

    // MARK: - Decryption / Opening

    /// Validates, authenticates, and decrypts an incoming `CommandEnvelope`.
    /// Rejects replayed, expired, modified, or untrusted envelopes.
    public static func open(
        envelope: CommandEnvelope,
        sessionKey: SymmetricKey,
        trustedSenderPublicKeyHex: String,
        expectedRecipientPublicKeyHex: String? = nil,
        sequenceCounter: SequenceCounter,
        expectedNonceSalt: Data? = nil,
        referenceTime: Date = Date()
    ) async throws -> CommandMessage {
        // 1. Check wire size bound
        guard let ciphertextData = Data(hexString: envelope.ciphertextHex) else {
            throw ChannelError.decryptionFailed
        }
        guard ciphertextData.count <= maximumPayloadSizeBytes else {
            throw ChannelError.oversizedPayload(ciphertextData.count)
        }

        // 2. Validate timestamp freshness against clock skew
        guard HandshakeTime.isTimestampValid(envelope.timestampMilliseconds, referenceTime: referenceTime) else {
            throw ChannelError.clockSkewExceeded(envelope.timestampMilliseconds)
        }

        // 3. Pre-flight check monotonic sequence counter without mutating state
        let isSeqFresh = await sequenceCounter.checkIncoming(envelope.sequenceNumber)
        guard isSeqFresh else {
            throw ChannelError.replayDetected(envelope.sequenceNumber)
        }

        // 4. Verify sender identity matches expected peer
        guard envelope.senderPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == trustedSenderPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            throw ChannelError.signatureVerificationFailed
        }

        // 4b. Verify recipient identity matches expected host when provided
        if let expectedRecipient = expectedRecipientPublicKeyHex {
            guard envelope.recipientPublicKeyHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == expectedRecipient.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
                throw ChannelError.recipientMismatch
            }
        }

        // 5. Verify digital signature over (AAD || Ciphertext || AuthTag)
        guard let authTagData = Data(hexString: envelope.authTagHex),
              let signatureData = Data(hexString: envelope.signatureHex),
              let nonceData = Data(hexString: envelope.nonceHex) else {
            throw ChannelError.decryptionFailed
        }

        // 5b. Verify deterministic nonce construction if session salt is bound
        if let salt = expectedNonceSalt {
            let expectedNonce = makeDeterministicNonce(salt: salt, sequenceNumber: envelope.sequenceNumber)
            guard Data(expectedNonce) == nonceData else {
                print("[SecureDiag][Open] FAILED deterministic nonce salt mismatch envelopeId=\(envelope.id.uuidString.prefix(8)) seq=\(envelope.sequenceNumber) nonceLen=\(nonceData.count)B saltLen=\(salt.count)B")
                throw ChannelError.decryptionFailed
            }
        }

        let aad = envelope.associatedDataPayload
        var signableBuffer = aad
        signableBuffer.append(ciphertextData)
        signableBuffer.append(authTagData)

        let isSigValid = CryptoIdentity.verify(
            signatureRaw: signatureData,
            for: signableBuffer,
            publicKeyHex: envelope.senderPublicKeyHex
        )
        guard isSigValid else {
            throw ChannelError.signatureVerificationFailed
        }

        // 6. AEAD Decryption
        let nonce: AES.GCM.Nonce
        do {
            nonce = try AES.GCM.Nonce(data: nonceData)
        } catch {
            throw ChannelError.decryptionFailed
        }

        guard let sealedBox = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertextData, tag: authTagData) else {
            throw ChannelError.decryptionFailed
        }

        let decryptedData: Data
        do {
            decryptedData = try AES.GCM.open(sealedBox, using: sessionKey, authenticating: aad)
            print("[SecureDiag][Open] OK envelopeId=\(envelope.id.uuidString.prefix(8)) seq=\(envelope.sequenceNumber) nonceLen=\(nonceData.count)B(hex) aadLen=\(aad.count)B ctLen=\(ciphertextData.count)B tagLen=\(authTagData.count)B")
        } catch {
            print("[SecureDiag][Open] FAILED AES.GCM.open envelopeId=\(envelope.id.uuidString.prefix(8)) seq=\(envelope.sequenceNumber) nonceLen=\(nonceData.count)B aadLen=\(aad.count)B ctLen=\(ciphertextData.count)B tagLen=\(authTagData.count)B")
            throw ChannelError.decryptionFailed
        }

        // 7. Deserialize CommandMessage
        guard let message = try? JSONDecoder().decode(CommandMessage.self, from: decryptedData) else {
            throw ChannelError.decodingFailed
        }

        // 8. Verify command message validity horizon
        guard !message.isExpired(at: referenceTime) else {
            throw ChannelError.payloadExpired
        }

        // 9. Commit sequence number into replay filter only after cryptographic authentication passes
        let isSeqCommitted = await sequenceCounter.validateAndAcceptIncoming(envelope.sequenceNumber)
        guard isSeqCommitted else {
            throw ChannelError.replayDetected(envelope.sequenceNumber)
        }

        return message
    }
}

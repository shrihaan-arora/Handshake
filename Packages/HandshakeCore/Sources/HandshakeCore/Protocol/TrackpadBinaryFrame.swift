import Foundation
import CryptoKit

/// Compact, authenticated binary wire frame for high-frequency trackpad movement and scrolling
/// over an already-established BLE session.
///
/// Wire layout (39 bytes total):
/// - Header / AAD (15 bytes):
///   - Byte 0:      Magic (`0x48`, 'H') — distinct from JSON (`0x7B`, '{')
///   - Byte 1:      Protocol version (`0x02`)
///   - Byte 2:      FrameType (`0x01` = moveRelative, `0x02` = scroll)
///   - Bytes 3..10: `sequenceNumber` (`UInt64`, big-endian)
///   - Bytes 11..14:`sessionTag` (4-byte prefix of `SHA256(sessionId.uuidString.utf8)`)
/// - Ciphertext (8 bytes, AES-256-GCM encrypted with `session.clientToHostKey` and
///   deterministic 12-byte nonce `[4B clientToHostNonceSalt][8B sequenceNumber]`):
///   - Bytes 0..1:  `deltaX` (`Int16` big-endian, fixed-point 0.1 px units)
///   - Bytes 2..3:  `deltaY` (`Int16` big-endian, fixed-point 0.1 px units)
///   - Bytes 4..7:  `trackpadSeq32` (`UInt32` big-endian)
/// - Authentication Tag (16 bytes):
///   - `AES.GCM.SealedBox.tag` authenticating the 15-byte AAD + 8-byte ciphertext.
public enum TrackpadBinaryFrame {
    public static let magicByte: UInt8 = 0x48
    public static let protocolVersion: UInt8 = 0x02
    public static let headerSize: Int = 15
    public static let plaintextSize: Int = 8
    public static let tagSize: Int = 16
    public static let wireSize: Int = headerSize + plaintextSize + tagSize // 39 bytes

    public enum FrameType: UInt8, Sendable, Equatable {
        case moveRelative = 0x01
        case scroll = 0x02

        public var commandType: CommandType {
            switch self {
            case .moveRelative: return .trackpadMove
            case .scroll: return .trackpadScroll
            }
        }
    }

    public enum FrameError: Error, LocalizedError, Equatable {
        case invalidLength(Int)
        case invalidMagic(UInt8)
        case unsupportedVersion(UInt8)
        case invalidFrameType(UInt8)
        case sessionMismatch
        case sequenceOverflow
        case replayDetected(UInt64)
        case nonFiniteValue
        case authenticationFailed

        public var errorDescription: String? {
            switch self {
            case .invalidLength(let len):
                return "Invalid binary trackpad frame length: \(len) bytes."
            case .invalidMagic(let magic):
                return "Invalid binary trackpad frame magic byte: 0x\(String(magic, radix: 16))."
            case .unsupportedVersion(let ver):
                return "Unsupported binary trackpad frame version: \(ver)."
            case .invalidFrameType(let ft):
                return "Invalid binary trackpad frame type: \(ft)."
            case .sessionMismatch:
                return "Binary trackpad frame session tag does not match active session."
            case .sequenceOverflow:
                return "Sequence number overflow."
            case .replayDetected(let seq):
                return "Replayed or stale binary trackpad sequence rejected: \(seq)."
            case .nonFiniteValue:
                return "Non-finite trackpad delta rejected."
            case .authenticationFailed:
                return "Binary trackpad frame AES-GCM authentication failed."
            }
        }
    }

    public struct DecodedFrame: Sendable, Equatable {
        public let frameType: FrameType
        public let sequenceNumber: UInt64
        public let dx: Double
        public let dy: Double
        public let trackpadSequence: UInt32
    }

    /// Computes a deterministic 4-byte session binding tag from `sessionId`.
    public static func sessionTag(for sessionId: UUID) -> Data {
        let digest = SHA256.hash(data: Data(sessionId.uuidString.utf8))
        return Data(digest.prefix(4))
    }

    /// Seals a relative move or scroll delta into a 39-byte AES-256-GCM authenticated binary frame.
    public static func seal(
        frameType: FrameType,
        dx: Double,
        dy: Double,
        sequenceNumber: UInt64,
        trackpadSequence: UInt32 = 0,
        sessionId: UUID,
        sessionKey: SymmetricKey,
        nonceSalt: Data
    ) throws -> Data {
        guard dx.isFinite, dy.isFinite else {
            throw FrameError.nonFiniteValue
        }
        guard sequenceNumber < UInt64.max else {
            throw FrameError.sequenceOverflow
        }

        let limit: Double = (frameType == .moveRelative) ? TrackpadPayload.maxMoveDelta : TrackpadPayload.maxScrollDelta
        let clampedX = TrackpadPayload.clamp(dx, limit: limit)
        let clampedY = TrackpadPayload.clamp(dy, limit: limit)
        let fixedX = Int16(clamping: Int((clampedX * 10.0).rounded()))
        let fixedY = Int16(clamping: Int((clampedY * 10.0).rounded()))

        var aad = Data(capacity: headerSize)
        aad.append(magicByte)
        aad.append(protocolVersion)
        aad.append(frameType.rawValue)
        var seqBE = sequenceNumber.bigEndian
        withUnsafeBytes(of: &seqBE) { aad.append(contentsOf: $0) }
        aad.append(sessionTag(for: sessionId))

        var plaintext = Data(capacity: plaintextSize)
        var xBE = fixedX.bigEndian
        var yBE = fixedY.bigEndian
        var tpSeqBE = trackpadSequence.bigEndian
        withUnsafeBytes(of: &xBE) { plaintext.append(contentsOf: $0) }
        withUnsafeBytes(of: &yBE) { plaintext.append(contentsOf: $0) }
        withUnsafeBytes(of: &tpSeqBE) { plaintext.append(contentsOf: $0) }

        let nonce = SecureChannel.makeDeterministicNonce(salt: nonceSalt, sequenceNumber: sequenceNumber)
        let sealed = try AES.GCM.seal(plaintext, using: sessionKey, nonce: nonce, authenticating: aad)

        var frame = Data(capacity: wireSize)
        frame.append(aad)
        frame.append(sealed.ciphertext)
        frame.append(sealed.tag)
        return frame
    }

    /// Validates header, session binding, replay sequence, and AES-GCM tag, returning the decoded deltas.
    public static func open(
        _ frameData: Data,
        sessionId: UUID,
        sessionKey: SymmetricKey,
        nonceSalt: Data,
        sequenceCounter: SequenceCounter
    ) async throws -> DecodedFrame {
        guard frameData.count == wireSize else {
            throw FrameError.invalidLength(frameData.count)
        }
        guard frameData[0] == magicByte else {
            throw FrameError.invalidMagic(frameData[0])
        }
        guard frameData[1] == protocolVersion else {
            throw FrameError.unsupportedVersion(frameData[1])
        }
        guard let frameType = FrameType(rawValue: frameData[2]) else {
            throw FrameError.invalidFrameType(frameData[2])
        }

        var seqBE: UInt64 = 0
        _ = withUnsafeMutableBytes(of: &seqBE) { dest in
            frameData.copyBytes(to: dest, from: 3..<11)
        }
        let sequenceNumber = UInt64(bigEndian: seqBE)

        let receivedTag = frameData.subdata(in: 11..<15)
        let expectedTag = sessionTag(for: sessionId)
        guard receivedTag == expectedTag else {
            throw FrameError.sessionMismatch
        }

        // Pre-flight replay check before mutating sequenceCounter
        let isFresh = await sequenceCounter.checkIncoming(sequenceNumber)
        guard isFresh else {
            throw FrameError.replayDetected(sequenceNumber)
        }

        let aad = frameData.subdata(in: 0..<headerSize)
        let ciphertext = frameData.subdata(in: headerSize..<(headerSize + plaintextSize))
        let gcmTag = frameData.subdata(in: (headerSize + plaintextSize)..<wireSize)
        let nonce = SecureChannel.makeDeterministicNonce(salt: nonceSalt, sequenceNumber: sequenceNumber)

        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: gcmTag)
            plaintext = try AES.GCM.open(box, using: sessionKey, authenticating: aad)
        } catch {
            throw FrameError.authenticationFailed
        }

        guard plaintext.count == plaintextSize else {
            throw FrameError.invalidLength(plaintext.count)
        }

        // Commit sequence number only after AES-GCM authentication succeeds
        let committed = await sequenceCounter.validateAndAcceptIncoming(sequenceNumber)
        guard committed else {
            throw FrameError.replayDetected(sequenceNumber)
        }

        var xBE: Int16 = 0
        var yBE: Int16 = 0
        var tpSeqBE: UInt32 = 0
        _ = withUnsafeMutableBytes(of: &xBE) { plaintext.copyBytes(to: $0, from: 0..<2) }
        _ = withUnsafeMutableBytes(of: &yBE) { plaintext.copyBytes(to: $0, from: 2..<4) }
        _ = withUnsafeMutableBytes(of: &tpSeqBE) { plaintext.copyBytes(to: $0, from: 4..<8) }

        let limit: Double = (frameType == .moveRelative) ? TrackpadPayload.maxMoveDelta : TrackpadPayload.maxScrollDelta
        let dx = TrackpadPayload.clamp(Double(Int16(bigEndian: xBE)) / 10.0, limit: limit)
        let dy = TrackpadPayload.clamp(Double(Int16(bigEndian: yBE)) / 10.0, limit: limit)
        let tpSeq = UInt32(bigEndian: tpSeqBE)

        return DecodedFrame(
            frameType: frameType,
            sequenceNumber: sequenceNumber,
            dx: dx,
            dy: dy,
            trackpadSequence: tpSeq
        )
    }
}

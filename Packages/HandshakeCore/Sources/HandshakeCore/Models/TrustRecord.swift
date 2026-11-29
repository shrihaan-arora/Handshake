import Foundation

/// Persistent record representing a locally trusted peer device.
/// Stored in the local keychain/secure database.
public struct TrustRecord: Codable, Sendable, Identifiable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let id: UUID
    public let peer: DeviceIdentity
    public let pairedAt: Date
    public var lastSeenAt: Date
    public var isRevoked: Bool
    public var revokedAt: Date?
    public var authorizedCapabilities: [CommandType]

    /// Optional 256-bit pairwise master key representation.
    /// Notice: Sanitized and isolated in Keychain via TrustStore; never serialized to wire payloads.
    public var preSharedKeyHex: String?

    private enum CodingKeys: String, CodingKey {
        case id
        case peer
        case pairedAt
        case lastSeenAt
        case isRevoked
        case revokedAt
        case authorizedCapabilities
        case preSharedKeyHex
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(UUID.self, forKey: .id)
        self.peer = try container.decode(DeviceIdentity.self, forKey: .peer)
        self.pairedAt = try container.decode(Date.self, forKey: .pairedAt)
        self.lastSeenAt = try container.decode(Date.self, forKey: .lastSeenAt)
        self.isRevoked = try container.decode(Bool.self, forKey: .isRevoked)
        self.revokedAt = try container.decodeIfPresent(Date.self, forKey: .revokedAt)
        self.authorizedCapabilities = try container.decode([CommandType].self, forKey: .authorizedCapabilities)
        // Decode if present for legacy Keychain migration only; never re-encoded.
        self.preSharedKeyHex = try container.decodeIfPresent(String.self, forKey: .preSharedKeyHex)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(peer, forKey: .peer)
        try container.encode(pairedAt, forKey: .pairedAt)
        try container.encode(lastSeenAt, forKey: .lastSeenAt)
        try container.encode(isRevoked, forKey: .isRevoked)
        try container.encodeIfPresent(revokedAt, forKey: .revokedAt)
        try container.encode(authorizedCapabilities, forKey: .authorizedCapabilities)
        // Intentionally omit preSharedKeyHex so secrets are never serialized into JSON.
    }

    public var description: String {
        "TrustRecord(id: \(id), peer: \(peer.displayName) [\(peer.shortFingerprint)], isRevoked: \(isRevoked), capabilities: \(authorizedCapabilities))"
    }

    public var debugDescription: String {
        "TrustRecord(id: \(id), peer: \(peer.displayName), isRevoked: \(isRevoked), hasPSK: \(preSharedKeyHex != nil))"
    }

    public init(
        id: UUID = UUID(),
        peer: DeviceIdentity,
        pairedAt: Date = Date(),
        lastSeenAt: Date = Date(),
        isRevoked: Bool = false,
        revokedAt: Date? = nil,
        authorizedCapabilities: [CommandType] = CommandType.allCases,
        preSharedKeyHex: String? = nil
    ) {
        self.id = id
        self.peer = peer
        self.pairedAt = pairedAt
        self.lastSeenAt = lastSeenAt
        self.isRevoked = isRevoked
        self.revokedAt = revokedAt
        self.authorizedCapabilities = authorizedCapabilities
        self.preSharedKeyHex = preSharedKeyHex
    }

    /// Mark the device as revoked, preventing future incoming commands.
    public mutating func revoke() {
        self.isRevoked = true
        if self.revokedAt == nil {
            self.revokedAt = Date()
        }
    }
}

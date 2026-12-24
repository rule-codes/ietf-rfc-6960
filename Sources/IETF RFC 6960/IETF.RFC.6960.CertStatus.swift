public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public enum CertStatus: Hashable {
        case good
        case revoked(IETF.RFC.`6960`.RevokedInfo)
        case unknown
    }
}

extension IETF.RFC.`6960`.CertStatus: ISO.`8825`.`1`.DER.Parseable, ISO.`8825`.`1`.DER.Serializable {
    public init(derEncoded node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) {
        switch node.identifier {
        case Self.goodIdentifier:
            _ = try ISO.`8824`.`1`.Null(derEncoded: node, withIdentifier: node.identifier)
            self = .good

        case Self.revokedIdentifier:
            self = .revoked(try IETF.RFC.`6960`.RevokedInfo(derEncoded: node, withIdentifier: node.identifier))

        case Self.unknownIdentifier:
            _ = try ISO.`8824`.`1`.Null(derEncoded: node, withIdentifier: node.identifier)
            self = .unknown

        default:
            throw ISO.`8824`.`1`.Error.unexpectedFieldType(node.identifier)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) {
        switch self {
        case .good:
            ISO.`8824`.`1`.Null().serialize(into: &coder, withIdentifier: Self.goodIdentifier)

        case .revoked(let info):
            try info.serialize(into: &coder, withIdentifier: Self.revokedIdentifier)

        case .unknown:
            ISO.`8824`.`1`.Null().serialize(into: &coder, withIdentifier: Self.unknownIdentifier)
        }
    }

    private static var goodIdentifier: ISO.`8824`.`1`.Identifier {
        ISO.`8824`.`1`.Identifier(tagWithNumber: 0, tagClass: .contextSpecific)
    }

    private static var revokedIdentifier: ISO.`8824`.`1`.Identifier {
        ISO.`8824`.`1`.Identifier(tagWithNumber: 1, tagClass: .contextSpecific)
    }

    private static var unknownIdentifier: ISO.`8824`.`1`.Identifier {
        ISO.`8824`.`1`.Identifier(tagWithNumber: 2, tagClass: .contextSpecific)
    }
}

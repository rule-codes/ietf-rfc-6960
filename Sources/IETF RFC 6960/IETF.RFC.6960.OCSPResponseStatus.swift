public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public enum OCSPResponseStatus: Int, Hashable {
        case successful = 0
        case malformedRequest = 1
        case internalError = 2
        case tryLater = 3
        case sigRequired = 5
        case unauthorized = 6
    }
}

extension IETF.RFC.`6960`.OCSPResponseStatus: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .enumerated
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        let value = try Int(derEncoded: node, withIdentifier: identifier)
        guard let status = Self(rawValue: value) else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "OCSPResponseStatus does not define \(value)")
        }
        self = status
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        let value = self.rawValue
        try value.serialize(into: &coder, withIdentifier: identifier)
    }
}

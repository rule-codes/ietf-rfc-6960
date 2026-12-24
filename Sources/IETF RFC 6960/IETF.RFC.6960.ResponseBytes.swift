public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct ResponseBytes: Hashable {
        public var responseType: ISO.`8824`.`1`.ObjectIdentifier

        public var response: ISO.`8824`.`1`.OctetString

        public init(responseType: ISO.`8824`.`1`.ObjectIdentifier, response: ISO.`8824`.`1`.OctetString) {
            self.responseType = responseType
            self.response = response
        }
    }
}

extension IETF.RFC.`6960`.ResponseBytes: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let responseType = try ISO.`8824`.`1`.ObjectIdentifier(derEncoded: &nodes)
            let response = try ISO.`8824`.`1`.OctetString(derEncoded: &nodes)
            return Self(responseType: responseType, response: response)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.responseType)
            try coder.serialize(self.response)
        }
    }
}

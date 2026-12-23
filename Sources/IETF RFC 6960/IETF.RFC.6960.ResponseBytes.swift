public import ISO_8824
public import ISO_8825

extension IETF.RFC.`6960` {
    @frozen public struct ResponseBytes: Hashable {
        public var responseType: ISO.`8824`.ObjectIdentifier

        public var response: ISO.`8824`.OctetString

        public init(responseType: ISO.`8824`.ObjectIdentifier, response: ISO.`8824`.OctetString) {
            self.responseType = responseType
            self.response = response
        }
    }
}

extension IETF.RFC.`6960`.ResponseBytes: ISO.`8825`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.Node, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        self = try ISO.`8825`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> Self in
            let responseType = try ISO.`8824`.ObjectIdentifier(derEncoded: &nodes)
            let response = try ISO.`8824`.OctetString(derEncoded: &nodes)
            return Self(responseType: responseType, response: response)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.DER.Serializer, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.DER.Serializer) throws(ISO.`8824`.Error) in
            try coder.serialize(self.responseType)
            try coder.serialize(self.response)
        }
    }
}

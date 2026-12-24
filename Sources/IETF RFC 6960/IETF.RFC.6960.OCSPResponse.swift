public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct OCSPResponse: Hashable {
        public var responseStatus: IETF.RFC.`6960`.OCSPResponseStatus

        public var responseBytes: IETF.RFC.`6960`.ResponseBytes?

        public init(responseStatus: IETF.RFC.`6960`.OCSPResponseStatus, responseBytes: IETF.RFC.`6960`.ResponseBytes? = nil) {
            self.responseStatus = responseStatus
            self.responseBytes = responseBytes
        }
    }
}

extension IETF.RFC.`6960`.OCSPResponse {
    public init(_ basicResponse: IETF.RFC.`6960`.BasicOCSPResponse) throws(ISO.`8824`.`1`.Error) {
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(basicResponse)
        self.init(
            responseStatus: .successful,
            responseBytes: IETF.RFC.`6960`.ResponseBytes(
                responseType: ISO.`8824`.`1`.ObjectIdentifier.OCSP.basicResponse,
                response: ISO.`8824`.`1`.OctetString(contentBytes: ArraySlice(serializer.serializedBytes))
            )
        )
    }
}

extension IETF.RFC.`6960`.OCSPResponse: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let responseStatus = try IETF.RFC.`6960`.OCSPResponseStatus(derEncoded: &nodes)
            let responseBytes = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                try IETF.RFC.`6960`.ResponseBytes(derEncoded: node)
            }
            return Self(responseStatus: responseStatus, responseBytes: responseBytes)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.responseStatus)
            if let responseBytes = self.responseBytes {
                try coder.serialize(responseBytes, explicitlyTaggedWithTagNumber: 0, tagClass: .contextSpecific)
            }
        }
    }
}

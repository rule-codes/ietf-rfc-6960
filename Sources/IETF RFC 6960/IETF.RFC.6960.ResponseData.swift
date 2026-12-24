public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct ResponseData: Hashable {
        public var responderID: IETF.RFC.`6960`.ResponderID

        public var producedAt: ISO.`8824`.`1`.GeneralizedTime

        public var responses: [IETF.RFC.`6960`.SingleResponse]

        public var responseExtensions: [IETF.RFC.`5280`.Extension]

        public init(
            responderID: IETF.RFC.`6960`.ResponderID,
            producedAt: ISO.`8824`.`1`.GeneralizedTime,
            responses: [IETF.RFC.`6960`.SingleResponse],
            responseExtensions: [IETF.RFC.`5280`.Extension] = []
        ) {
            self.responderID = responderID
            self.producedAt = producedAt
            self.responses = responses
            self.responseExtensions = responseExtensions
        }
    }
}

extension IETF.RFC.`6960`.ResponseData: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            try ISO.`8825`.`1`.DER.version(&nodes)
            let responderID = try IETF.RFC.`6960`.ResponderID(derEncoded: &nodes)
            let producedAt = try ISO.`8824`.`1`.GeneralizedTime(derEncoded: &nodes)
            let responses = try ISO.`8825`.`1`.DER.sequence(of: IETF.RFC.`6960`.SingleResponse.self, identifier: .sequence, nodes: &nodes)
            let responseExtensions = try ISO.`8825`.`1`.DER.extensions(&nodes, tagNumber: 1)
            return Self(
                responderID: responderID,
                producedAt: producedAt,
                responses: responses,
                responseExtensions: responseExtensions
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.responderID)
            try coder.serialize(self.producedAt)
            try coder.serializeSequenceOf(self.responses)
            try coder.serialize(extensions: self.responseExtensions, tagNumber: 1)
        }
    }
}

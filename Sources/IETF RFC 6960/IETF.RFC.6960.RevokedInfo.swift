public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct RevokedInfo: Hashable {
        public var revocationTime: ISO.`8824`.`1`.GeneralizedTime

        public var revocationReason: IETF.RFC.`5280`.CRLReason?

        public init(revocationTime: ISO.`8824`.`1`.GeneralizedTime, revocationReason: IETF.RFC.`5280`.CRLReason? = nil) {
            self.revocationTime = revocationTime
            self.revocationReason = revocationReason
        }
    }
}

extension IETF.RFC.`6960`.RevokedInfo: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let revocationTime = try ISO.`8824`.`1`.GeneralizedTime(derEncoded: &nodes)
            let revocationReason = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                try IETF.RFC.`5280`.CRLReason(derEncoded: node)
            }
            return Self(revocationTime: revocationTime, revocationReason: revocationReason)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.revocationTime)
            if let revocationReason = self.revocationReason {
                try coder.serialize(revocationReason, explicitlyTaggedWithTagNumber: 0, tagClass: .contextSpecific)
            }
        }
    }
}

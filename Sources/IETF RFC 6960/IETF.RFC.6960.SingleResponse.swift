public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct SingleResponse: Hashable {
        public var certID: IETF.RFC.`6960`.CertID

        public var certStatus: IETF.RFC.`6960`.CertStatus

        public var thisUpdate: ISO.`8824`.`1`.GeneralizedTime

        public var nextUpdate: ISO.`8824`.`1`.GeneralizedTime?

        public var singleExtensions: [IETF.RFC.`5280`.Extension]

        public init(
            certID: IETF.RFC.`6960`.CertID,
            certStatus: IETF.RFC.`6960`.CertStatus,
            thisUpdate: ISO.`8824`.`1`.GeneralizedTime,
            nextUpdate: ISO.`8824`.`1`.GeneralizedTime? = nil,
            singleExtensions: [IETF.RFC.`5280`.Extension] = []
        ) {
            self.certID = certID
            self.certStatus = certStatus
            self.thisUpdate = thisUpdate
            self.nextUpdate = nextUpdate
            self.singleExtensions = singleExtensions
        }
    }
}

extension IETF.RFC.`6960`.SingleResponse: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let certID = try IETF.RFC.`6960`.CertID(derEncoded: &nodes)
            let certStatus = try IETF.RFC.`6960`.CertStatus(derEncoded: &nodes)
            let thisUpdate = try ISO.`8824`.`1`.GeneralizedTime(derEncoded: &nodes)
            let nextUpdate = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                try ISO.`8824`.`1`.GeneralizedTime(derEncoded: node)
            }
            let singleExtensions = try ISO.`8825`.`1`.DER.extensions(&nodes, tagNumber: 1)
            return Self(
                certID: certID,
                certStatus: certStatus,
                thisUpdate: thisUpdate,
                nextUpdate: nextUpdate,
                singleExtensions: singleExtensions
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.certID)
            try coder.serialize(self.certStatus)
            try coder.serialize(self.thisUpdate)
            if let nextUpdate = self.nextUpdate {
                try coder.serialize(nextUpdate, explicitlyTaggedWithTagNumber: 0, tagClass: .contextSpecific)
            }
            try coder.serialize(extensions: self.singleExtensions, tagNumber: 1)
        }
    }
}

public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct TBSRequest: Hashable {
        public var requestorName: IETF.RFC.`5280`.GeneralName?

        public var requestList: [IETF.RFC.`6960`.Request]

        public var requestExtensions: [IETF.RFC.`5280`.Extension]

        public init(
            requestorName: IETF.RFC.`5280`.GeneralName? = nil,
            requestList: [IETF.RFC.`6960`.Request],
            requestExtensions: [IETF.RFC.`5280`.Extension] = []
        ) {
            self.requestorName = requestorName
            self.requestList = requestList
            self.requestExtensions = requestExtensions
        }
    }
}

extension IETF.RFC.`6960`.TBSRequest: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            try ISO.`8825`.`1`.DER.version(&nodes)
            let requestorName = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 1, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                try IETF.RFC.`5280`.GeneralName(derEncoded: node)
            }
            let requestList = try ISO.`8825`.`1`.DER.sequence(of: IETF.RFC.`6960`.Request.self, identifier: .sequence, nodes: &nodes)
            let requestExtensions = try ISO.`8825`.`1`.DER.extensions(&nodes, tagNumber: 2)
            return Self(requestorName: requestorName, requestList: requestList, requestExtensions: requestExtensions)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            if let requestorName = self.requestorName {
                try coder.serialize(requestorName, explicitlyTaggedWithTagNumber: 1, tagClass: .contextSpecific)
            }
            try coder.serializeSequenceOf(self.requestList)
            try coder.serialize(extensions: self.requestExtensions, tagNumber: 2)
        }
    }
}

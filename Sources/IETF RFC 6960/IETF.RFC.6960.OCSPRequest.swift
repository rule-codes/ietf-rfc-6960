public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct OCSPRequest: Hashable {
        public let tbsRequest: IETF.RFC.`6960`.TBSRequest

        public let optionalSignature: IETF.RFC.`6960`.Signature?

        public let tbsRequestBytes: [UInt8]

        public init(
            tbsRequest: IETF.RFC.`6960`.TBSRequest,
            optionalSignature: IETF.RFC.`6960`.Signature? = nil
        ) throws(ISO.`8824`.`1`.Error) {
            var serializer = ISO.`8825`.`1`.DER.Serializer()
            try serializer.serialize(tbsRequest)
            self.init(
                tbsRequest: tbsRequest,
                optionalSignature: optionalSignature,
                tbsRequestBytes: serializer.serializedBytes
            )
        }

        init(
            tbsRequest: IETF.RFC.`6960`.TBSRequest,
            optionalSignature: IETF.RFC.`6960`.Signature?,
            tbsRequestBytes: [UInt8]
        ) {
            self.tbsRequest = tbsRequest
            self.optionalSignature = optionalSignature
            self.tbsRequestBytes = tbsRequestBytes
        }
    }
}

extension IETF.RFC.`6960`.OCSPRequest {
    public init(_ certIDs: [IETF.RFC.`6960`.CertID], nonce: IETF.RFC.`6960`.Nonce? = nil) throws(ISO.`8824`.`1`.Error) {
        var extensions: [IETF.RFC.`5280`.Extension] = []
        if let nonce {
            guard IETF.RFC.`6960`.Nonce.requestLengths.contains(nonce.bytes.count) else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "A requester's Nonce has at least 32 octets; got \(nonce.bytes.count)")
            }
            extensions.append(try nonce.makeExtension())
        }
        try self.init(
            tbsRequest: IETF.RFC.`6960`.TBSRequest(
                requestList: certIDs.map { IETF.RFC.`6960`.Request(reqCert: $0) },
                requestExtensions: extensions
            )
        )
    }
}

extension IETF.RFC.`6960`.OCSPRequest: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            guard let tbsNode = nodes.next() else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "OCSPRequest is missing tbsRequest")
            }
            let tbsRequest = try IETF.RFC.`6960`.TBSRequest(derEncoded: tbsNode)
            let optionalSignature = try ISO.`8825`.`1`.DER.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                try IETF.RFC.`6960`.Signature(derEncoded: node)
            }
            return Self(
                tbsRequest: tbsRequest,
                optionalSignature: optionalSignature,
                tbsRequestBytes: Array(tbsNode.encodedBytes)
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            coder.serializeRawBytes(self.tbsRequestBytes)
            if let optionalSignature = self.optionalSignature {
                try coder.serialize(optionalSignature, explicitlyTaggedWithTagNumber: 0, tagClass: .contextSpecific)
            }
        }
    }
}

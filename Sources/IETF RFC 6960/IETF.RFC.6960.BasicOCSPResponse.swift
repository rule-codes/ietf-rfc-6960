public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct BasicOCSPResponse: Hashable {
        public let tbsResponseData: IETF.RFC.`6960`.ResponseData

        public let signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public let signature: ISO.`8824`.`1`.BitString

        public let certs: [IETF.RFC.`5280`.Certificate]?

        public let tbsResponseDataBytes: [UInt8]

        public init(
            tbsResponseData: IETF.RFC.`6960`.ResponseData,
            signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
            signature: ISO.`8824`.`1`.BitString,
            certs: [IETF.RFC.`5280`.Certificate]? = nil
        ) throws(ISO.`8824`.`1`.Error) {
            var serializer = ISO.`8825`.`1`.DER.Serializer()
            try serializer.serialize(tbsResponseData)
            self.init(
                tbsResponseData: tbsResponseData,
                signatureAlgorithm: signatureAlgorithm,
                signature: signature,
                certs: certs,
                tbsResponseDataBytes: serializer.serializedBytes
            )
        }

        init(
            tbsResponseData: IETF.RFC.`6960`.ResponseData,
            signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
            signature: ISO.`8824`.`1`.BitString,
            certs: [IETF.RFC.`5280`.Certificate]?,
            tbsResponseDataBytes: [UInt8]
        ) {
            self.tbsResponseData = tbsResponseData
            self.signatureAlgorithm = signatureAlgorithm
            self.signature = signature
            self.certs = certs
            self.tbsResponseDataBytes = tbsResponseDataBytes
        }
    }
}

extension IETF.RFC.`6960`.BasicOCSPResponse: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            guard let tbsNode = nodes.next() else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "BasicOCSPResponse is missing tbsResponseData")
            }
            let tbsResponseData = try IETF.RFC.`6960`.ResponseData(derEncoded: tbsNode)
            let signatureAlgorithm = try IETF.RFC.`5280`.AlgorithmIdentifier(derEncoded: &nodes)
            let signature = try ISO.`8824`.`1`.BitString(derEncoded: &nodes)
            let certs = try ISO.`8825`.`1`.DER.certificates(&nodes)
            return Self(
                tbsResponseData: tbsResponseData,
                signatureAlgorithm: signatureAlgorithm,
                signature: signature,
                certs: certs,
                tbsResponseDataBytes: Array(tbsNode.encodedBytes)
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            coder.serializeRawBytes(self.tbsResponseDataBytes)
            try coder.serialize(self.signatureAlgorithm)
            try coder.serialize(self.signature)
            try coder.serialize(optional: self.certs, tagNumber: 0)
        }
    }
}

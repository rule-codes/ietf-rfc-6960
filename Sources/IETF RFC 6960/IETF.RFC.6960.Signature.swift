public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct Signature: Hashable {
        public var signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public var signature: ISO.`8824`.`1`.BitString

        public var certs: [IETF.RFC.`5280`.Certificate]?

        public init(
            signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
            signature: ISO.`8824`.`1`.BitString,
            certs: [IETF.RFC.`5280`.Certificate]? = nil
        ) {
            self.signatureAlgorithm = signatureAlgorithm
            self.signature = signature
            self.certs = certs
        }
    }
}

extension IETF.RFC.`6960`.Signature: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let signatureAlgorithm = try IETF.RFC.`5280`.AlgorithmIdentifier(derEncoded: &nodes)
            let signature = try ISO.`8824`.`1`.BitString(derEncoded: &nodes)
            let certs = try ISO.`8825`.`1`.DER.certificates(&nodes)
            return Self(signatureAlgorithm: signatureAlgorithm, signature: signature, certs: certs)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.signatureAlgorithm)
            try coder.serialize(self.signature)
            try coder.serialize(optional: self.certs, tagNumber: 0)
        }
    }
}

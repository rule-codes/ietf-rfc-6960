public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct CertID: Hashable {
        public var hashAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public var issuerNameHash: ISO.`8824`.`1`.OctetString

        public var issuerKeyHash: ISO.`8824`.`1`.OctetString

        public var serialNumber: IETF.RFC.`5280`.Certificate.SerialNumber

        public init(
            hashAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
            issuerNameHash: ISO.`8824`.`1`.OctetString,
            issuerKeyHash: ISO.`8824`.`1`.OctetString,
            serialNumber: IETF.RFC.`5280`.Certificate.SerialNumber
        ) {
            self.hashAlgorithm = hashAlgorithm
            self.issuerNameHash = issuerNameHash
            self.issuerKeyHash = issuerKeyHash
            self.serialNumber = serialNumber
        }
    }
}

extension IETF.RFC.`6960`.CertID {
    public init(
        of certificate: IETF.RFC.`5280`.Certificate,
        issuedBy issuer: IETF.RFC.`5280`.TrustAnchor,
        hashAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
        hashing digest: ([UInt8]) -> [UInt8]
    ) throws(Error) {
        guard certificate.tbsCertificate.issuer == issuer.name else {
            throw .issuer
        }
        var name = ISO.`8825`.`1`.DER.Serializer()
        do throws(ISO.`8824`.`1`.Error) {
            try name.serialize(certificate.tbsCertificate.issuer)
        } catch {
            throw .malformed(error)
        }
        self.init(
            hashAlgorithm: hashAlgorithm,
            issuerNameHash: ISO.`8824`.`1`.OctetString(contentBytes: ArraySlice(digest(name.serializedBytes))),
            issuerKeyHash: ISO.`8824`.`1`.OctetString(contentBytes: ArraySlice(digest(Array(issuer.subjectPublicKeyInfo.subjectPublicKey.bytes)))),
            serialNumber: certificate.tbsCertificate.serialNumber
        )
    }

    public func identifies(sameCertificateAs other: Self) -> Bool {
        self.hashAlgorithm.algorithm == other.hashAlgorithm.algorithm
            && self.issuerNameHash == other.issuerNameHash
            && self.issuerKeyHash == other.issuerKeyHash
            && self.serialNumber == other.serialNumber
    }
}

extension IETF.RFC.`6960`.CertID: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let hashAlgorithm = try IETF.RFC.`5280`.AlgorithmIdentifier(derEncoded: &nodes)
            let issuerNameHash = try ISO.`8824`.`1`.OctetString(derEncoded: &nodes)
            let issuerKeyHash = try ISO.`8824`.`1`.OctetString(derEncoded: &nodes)
            let serialNumber = try IETF.RFC.`5280`.Certificate.SerialNumber(derEncoded: &nodes)
            return Self(
                hashAlgorithm: hashAlgorithm,
                issuerNameHash: issuerNameHash,
                issuerKeyHash: issuerKeyHash,
                serialNumber: serialNumber
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.hashAlgorithm)
            try coder.serialize(self.issuerNameHash)
            try coder.serialize(self.issuerKeyHash)
            try coder.serialize(self.serialNumber)
        }
    }
}

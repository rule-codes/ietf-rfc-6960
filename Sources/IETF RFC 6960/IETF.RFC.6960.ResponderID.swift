public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public enum ResponderID: Hashable {
        case byName(IETF.RFC.`5280`.Name)
        case byKey(ISO.`8824`.`1`.OctetString)
    }
}

extension IETF.RFC.`6960`.ResponderID {
    public func identifies(_ responder: IETF.RFC.`5280`.TrustAnchor, hashing sha1: ([UInt8]) -> [UInt8]) -> Bool {
        switch self {
        case .byName(let name): name == responder.name
        case .byKey(let hash): hash.bytes.elementsEqual(sha1(Array(responder.subjectPublicKeyInfo.subjectPublicKey.bytes)))
        }
    }
}

extension IETF.RFC.`6960`.ResponderID: ISO.`8825`.`1`.DER.Parseable, ISO.`8825`.`1`.DER.Serializable {
    public init(derEncoded node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) {
        switch node.identifier {
        case ISO.`8824`.`1`.Identifier(tagWithNumber: 1, tagClass: .contextSpecific):
            self = try ISO.`8825`.`1`.DER.explicitlyTagged(node, tagNumber: 1, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                .byName(try IETF.RFC.`5280`.Name(derEncoded: node))
            }

        case ISO.`8824`.`1`.Identifier(tagWithNumber: 2, tagClass: .contextSpecific):
            self = try ISO.`8825`.`1`.DER.explicitlyTagged(node, tagNumber: 2, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
                .byKey(try ISO.`8824`.`1`.OctetString(derEncoded: node))
            }

        default:
            throw ISO.`8824`.`1`.Error.unexpectedFieldType(node.identifier)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) {
        switch self {
        case .byName(let name):
            try coder.serialize(name, explicitlyTaggedWithTagNumber: 1, tagClass: .contextSpecific)

        case .byKey(let hash):
            try coder.serialize(hash, explicitlyTaggedWithTagNumber: 2, tagClass: .contextSpecific)
        }
    }
}

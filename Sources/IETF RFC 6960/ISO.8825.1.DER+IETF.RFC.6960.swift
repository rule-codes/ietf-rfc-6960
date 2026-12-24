internal import IETF_RFC_5280
internal import ISO_8824_1
internal import ISO_8825_1

extension ISO.`8825`.`1`.DER {
    static func extensions(
        _ nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator,
        tagNumber: UInt
    ) throws(ISO.`8824`.`1`.Error) -> [IETF.RFC.`5280`.Extension] {
        try Self.optionalExplicitlyTagged(&nodes, tagNumber: tagNumber, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
            let extensions = try Self.sequence(of: IETF.RFC.`5280`.Extension.self, identifier: .sequence, rootNode: node)
            guard !extensions.isEmpty else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Extensions is SEQUENCE SIZE (1..MAX); an empty list must be encoded as an absent field")
            }
            return extensions
        } ?? []
    }

    static func certificates(
        _ nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator
    ) throws(ISO.`8824`.`1`.Error) -> [IETF.RFC.`5280`.Certificate]? {
        try Self.optionalExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { (node: ISO.`8825`.`1`.Node) throws(ISO.`8824`.`1`.Error) in
            try Self.sequence(of: IETF.RFC.`5280`.Certificate.self, identifier: .sequence, rootNode: node)
        }
    }

    static func version(_ nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) {
        let version = try Self.decodeDefaultExplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific, defaultValue: 0)
        guard version == 0 else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "RFC 6960 defines version v1(0) only; got \(version)")
        }
    }
}

extension ISO.`8825`.`1`.DER.Serializer {
    mutating func serialize<Element: ISO.`8825`.`1`.DER.Serializable>(
        optional elements: [Element]?,
        tagNumber: UInt
    ) throws(ISO.`8824`.`1`.Error) where Element.ASN1Failure == ISO.`8824`.`1`.Error {
        guard let elements else { return }
        try self.serialize(explicitlyTaggedWithTagNumber: tagNumber, tagClass: .contextSpecific) { (coder: inout Self) throws(ISO.`8824`.`1`.Error) in
            try coder.serializeSequenceOf(elements)
        }
    }

    mutating func serialize(extensions: [IETF.RFC.`5280`.Extension], tagNumber: UInt) throws(ISO.`8824`.`1`.Error) {
        try self.serialize(optional: extensions.isEmpty ? nil : extensions, tagNumber: tagNumber)
    }
}

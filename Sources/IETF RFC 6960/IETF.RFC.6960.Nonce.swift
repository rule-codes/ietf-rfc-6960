public import IETF_RFC_5280
public import ISO_8824_1
internal import ISO_8825_1

extension IETF.RFC.`6960` {
    @frozen public struct Nonce: Hashable {
        public let bytes: ArraySlice<UInt8>

        public init(bytes: ArraySlice<UInt8>) throws(ISO.`8824`.`1`.Error) {
            guard Self.lengths.contains(bytes.count) else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Nonce is OCTET STRING (SIZE(1..128)); got \(bytes.count) octets")
            }
            self.bytes = bytes
        }
    }
}

extension IETF.RFC.`6960`.Nonce {
    static let lengths = 1...128

    static let requestLengths = 32...Self.lengths.upperBound

    public static let extensionID: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 6, 1, 5, 5, 7, 48, 1, 2]

    public init(_ `extension`: IETF.RFC.`5280`.Extension) throws(ISO.`8824`.`1`.Error) {
        guard `extension`.extnID == Self.extensionID else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Expected id-pkix-ocsp-nonce, got \(`extension`.extnID)")
        }
        try self.init(bytes: try ISO.`8824`.`1`.OctetString(derEncoded: `extension`.extnValue.bytes).bytes)
    }

    public func makeExtension() throws(ISO.`8824`.`1`.Error) -> IETF.RFC.`5280`.Extension {
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(ISO.`8824`.`1`.OctetString(contentBytes: self.bytes))
        return IETF.RFC.`5280`.Extension(
            extnID: Self.extensionID,
            critical: false,
            extnValue: ISO.`8824`.`1`.OctetString(contentBytes: ArraySlice(serializer.serializedBytes))
        )
    }
}

import Byte
import IETF_RFC_5280
import IETF_RFC_6960
import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import NIST_FIPS_180
import Testing
import Time

func derBytes<Value: ISO.`8825`.`1`.DER.Serializable>(of value: Value) throws(ISO.`8824`.`1`.Error) -> [UInt8]
where Value.ASN1Failure == ISO.`8824`.`1`.Error {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.serialize(value)
    return serializer.serializedBytes
}

func rewritten<T: ISO.`8825`.`1`.DER.Parseable & ISO.`8825`.`1`.DER.Serializable>(_ bytes: [UInt8], as type: T.Type) throws(ISO.`8824`.`1`.Error) -> [UInt8]
where T.ASN1Failure == ISO.`8824`.`1`.Error {
    try derBytes(of: try T(derEncoded: bytes))
}

func sha1(_ bytes: [UInt8]) -> [UInt8] {
    NIST.FIPS.`180`.SHA1.digest(bytes.map { Byte(bitPattern: $0) }).bytes.map(\.bitPattern)
}

func sha256(_ bytes: [UInt8]) -> [UInt8] {
    NIST.FIPS.`180`.SHA256.digest(bytes.map { Byte(bitPattern: $0) }).bytes.map(\.bitPattern)
}

func verify(
    _ signed: [UInt8],
    _ algorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
    _ signature: ISO.`8824`.`1`.BitString,
    _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo
) -> Bool {
    guard algorithm.algorithm == [1, 2, 840, 113549, 1, 1, 11] else { return false }
    do throws(ISO.`8824`.`1`.Error) {
        let key = try IETF.RFC.`8017`.Key(derEncoded: key.subjectPublicKey.bytes)
        return IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).verify(Array(signature.bytes), for: signed, key: key)
    } catch {
        return false
    }
}

extension Fixture {
    static let sha1Algorithm = IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 14, 3, 2, 26])

    static func issuer() throws -> IETF.RFC.`5280`.TrustAnchor {
        try #require(IETF.RFC.`5280`.TrustAnchor(try IETF.RFC.`5280`.Certificate(derEncoded: Self.rootCertificate)))
    }

    static func certID(of certificate: [UInt8]) throws -> IETF.RFC.`6960`.CertID {
        try IETF.RFC.`6960`.CertID(
            of: try IETF.RFC.`5280`.Certificate(derEncoded: certificate),
            issuedBy: try Self.issuer(),
            hashAlgorithm: Self.sha1Algorithm,
            hashing: sha1
        )
    }

    static func nonce(of request: [UInt8]) throws -> IETF.RFC.`6960`.Nonce? {
        try IETF.RFC.`6960`.OCSPRequest(derEncoded: request).tbsRequest.requestExtensions.first.map { try IETF.RFC.`6960`.Nonce($0) }
    }

    static func instant(_ day: Int, hours: Int = 12) throws -> Time.Instant {
        try IETF.RFC.`5280`.Time.generalTime(
            ISO.`8824`.`1`.GeneralizedTime(year: 2026, month: 12, day: day, hours: hours, minutes: 0, seconds: 0, fractionalSeconds: 0)
        ).instant
    }

    static func basic(_ response: [UInt8]) throws -> IETF.RFC.`6960`.BasicOCSPResponse? {
        try IETF.RFC.`6960`.OCSPResponse(derEncoded: response).responseBytes.map {
            try IETF.RFC.`6960`.BasicOCSPResponse(derEncoded: $0.response.bytes)
        }
    }
}

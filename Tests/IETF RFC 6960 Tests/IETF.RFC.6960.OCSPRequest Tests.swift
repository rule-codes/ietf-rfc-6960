import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite
struct `IETF.RFC.6960.OCSPRequest Tests` {
    @Test(arguments: [Fixture.goodRequest, Fixture.bothRequest, Fixture.plainRequest, Fixture.sha256Request, Fixture.signedRequest])
    func `A request of openssl is written back to the same bytes`(bytes: [UInt8]) throws {
        #expect(try rewritten(bytes, as: IETF.RFC.`6960`.OCSPRequest.self) == bytes)
        let request = try IETF.RFC.`6960`.OCSPRequest(derEncoded: bytes)
        #expect(try derBytes(of: request.tbsRequest) == request.tbsRequestBytes)
    }

    @Test
    func `A request is made from identifiers and a nonce`() throws {
        var identifiers = [try Fixture.certID(of: Fixture.goodCertificate), try Fixture.certID(of: Fixture.revokedCertificate)]
        for index in identifiers.indices {
            identifiers[index].hashAlgorithm.parameters = try ISO.`8825`.`1`.`Any`(erasing: ISO.`8824`.`1`.Null())
        }
        let request = try IETF.RFC.`6960`.OCSPRequest(identifiers, nonce: try Fixture.nonce(of: Fixture.bothRequest))
        #expect(try derBytes(of: request) == Fixture.bothRequest)
        let plain = try IETF.RFC.`6960`.OCSPRequest(Array(identifiers.prefix(1)))
        #expect(try derBytes(of: plain) == Fixture.plainRequest)
    }

    @Test
    func `A signed request names its requestor and holds the signed bytes`() throws {
        let request = try IETF.RFC.`6960`.OCSPRequest(derEncoded: Fixture.signedRequest)
        let certificate = try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.goodCertificate)
        let signature = try #require(request.optionalSignature)
        #expect(request.tbsRequest.requestorName == .directoryName(certificate.tbsCertificate.subject))
        #expect(signature.certs?.first == certificate)
        #expect(
            verify(request.tbsRequestBytes, signature.signatureAlgorithm, signature.signature, certificate.tbsCertificate.subjectPublicKeyInfo)
        )
    }

    @Test
    func `A request of another version is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.OCSPRequest(derEncoded: [0x30, 0x09, 0x30, 0x07, 0xa0, 0x03, 0x02, 0x01, 0x01, 0x30, 0x00])
        }
    }
}

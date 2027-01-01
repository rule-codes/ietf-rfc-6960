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
        let nonce = try #require(try Fixture.nonce(of: Fixture.bothRequest))
        let request = try IETF.RFC.`6960`.OCSPRequest(
            tbsRequest: IETF.RFC.`6960`.TBSRequest(
                requestList: identifiers.map { IETF.RFC.`6960`.Request(reqCert: $0) },
                requestExtensions: [try nonce.makeExtension()]
            )
        )
        #expect(try derBytes(of: request) == Fixture.bothRequest)
        let plain = try IETF.RFC.`6960`.OCSPRequest(Array(identifiers.prefix(1)))
        #expect(try derBytes(of: plain) == Fixture.plainRequest)
    }

    @Test(arguments: [32, 128])
    func `A requester's nonce has at least 32 octets`(count: Int) throws {
        let identifier = try Fixture.certID(of: Fixture.goodCertificate)
        let nonce = try IETF.RFC.`6960`.Nonce(bytes: ArraySlice(repeating: 7, count: count))
        let request = try IETF.RFC.`6960`.OCSPRequest([identifier], nonce: nonce)
        #expect(request.tbsRequest.requestExtensions == [try nonce.makeExtension()])
    }

    @Test(arguments: [1, 16, 31])
    func `A request with a shorter nonce is not made`(count: Int) throws {
        let identifier = try Fixture.certID(of: Fixture.goodCertificate)
        let nonce = try IETF.RFC.`6960`.Nonce(bytes: ArraySlice(repeating: 7, count: count))
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.OCSPRequest([identifier], nonce: nonce)
        }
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

    @Test
    func `A version other than the first is named as the fault`() {
        #expect(throws: ISO.`8824`.`1`.Error.invalidASN1Object(reason: "")) {
            try IETF.RFC.`6960`.TBSRequest(derEncoded: [0x30, 0x07, 0xa0, 0x03, 0x02, 0x01, 0x01, 0x30, 0x00])
        }
    }

    @Test
    func `A request without content, or with an empty list of extensions, is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.invalidASN1Object(reason: "")) {
            try IETF.RFC.`6960`.OCSPRequest(derEncoded: [0x30, 0x00])
        }
        #expect(throws: ISO.`8824`.`1`.Error.invalidASN1Object(reason: "")) {
            try IETF.RFC.`6960`.TBSRequest(derEncoded: [0x30, 0x06, 0x30, 0x00, 0xa2, 0x02, 0x30, 0x00])
        }
    }

    @Test
    func `The extensions of one certificate's request are written under tag 0`() throws {
        let `extension` = IETF.RFC.`5280`.Extension(extnID: [1, 2, 3], critical: false, extnValue: ISO.`8824`.`1`.OctetString(contentBytes: []))
        let request = IETF.RFC.`6960`.Request(
            reqCert: try Fixture.certID(of: Fixture.goodCertificate),
            singleRequestExtensions: [`extension`]
        )
        let bytes = try derBytes(of: request)
        #expect(bytes.suffix(12) == [0xa0, 0x0a, 0x30, 0x08, 0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x04, 0x00])
        #expect(try IETF.RFC.`6960`.Request(derEncoded: bytes) == request)
    }
}

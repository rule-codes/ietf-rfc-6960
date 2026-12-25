import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite
struct `IETF.RFC.6960.CertID Tests` {
    @Test
    func `The identifier of a certificate is the one openssl asks for`() throws {
        let asked = try IETF.RFC.`6960`.OCSPRequest(derEncoded: Fixture.goodRequest).tbsRequest.requestList.map(\.reqCert)
        let made = try Fixture.certID(of: Fixture.goodCertificate)
        #expect(asked.map { $0.identifies(sameCertificateAs: made) } == [true])
        #expect(try made.identifies(sameCertificateAs: Fixture.certID(of: Fixture.revokedCertificate)) == false)
    }

    @Test
    func `The caller chooses the digest`() throws {
        let asked = try IETF.RFC.`6960`.OCSPRequest(derEncoded: Fixture.sha256Request).tbsRequest.requestList.map(\.reqCert)
        let made = try IETF.RFC.`6960`.CertID(
            of: try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.goodCertificate),
            issuedBy: try Fixture.issuer(),
            hashAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [2, 16, 840, 1, 101, 3, 4, 2, 1]),
            hashing: sha256
        )
        #expect(asked.map { $0.identifies(sameCertificateAs: made) } == [true])
    }

    @Test
    func `A certificate of another issuer is refused`() throws {
        let certificate = try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.goodCertificate)
        let other = try #require(IETF.RFC.`5280`.TrustAnchor(try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.otherCertificate)))
        #expect(throws: IETF.RFC.`6960`.CertID.Error.issuer) {
            try IETF.RFC.`6960`.CertID(of: certificate, issuedBy: other, hashAlgorithm: Fixture.sha1Algorithm, hashing: sha1)
        }
    }
}

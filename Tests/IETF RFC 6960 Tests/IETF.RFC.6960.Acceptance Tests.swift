import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing
import Time

@Suite
struct `IETF.RFC.6960.Acceptance Tests` {
    private func failure(
        of response: [UInt8],
        for certificate: [UInt8] = Fixture.goodCertificate,
        askedWith request: [UInt8]? = Fixture.goodRequest,
        at instant: Time.Instant? = nil,
        maximumAge: Duration = .seconds(864_000),
        leeway: Duration = .zero,
        issuer: IETF.RFC.`5280`.TrustAnchor? = nil
    ) throws -> IETF.RFC.`6960`.Acceptance.Error? {
        let acceptance = IETF.RFC.`6960`.Acceptance(
            of: try Fixture.certID(of: certificate),
            issuedBy: try issuer ?? Fixture.issuer(),
            nonce: try request.flatMap { try Fixture.nonce(of: $0) },
            maximumAge: maximumAge,
            leeway: leeway
        )
        let response = try IETF.RFC.`6960`.OCSPResponse(derEncoded: response)
        let moment = try instant ?? Fixture.instant(24)
        do throws(IETF.RFC.`6960`.Acceptance.Error) {
            try acceptance.validate(response, at: moment, hashing: sha1, verifying: verify)
            return nil
        } catch {
            return error
        }
    }

    private func isRevoked(_ failure: IETF.RFC.`6960`.Acceptance.Error?) throws -> Bool {
        let moment = try ISO.`8824`.`1`.GeneralizedTime(year: 2026, month: 12, day: 1, hours: 12, minutes: 0, seconds: 0, fractionalSeconds: 0)
        return failure == .revoked(IETF.RFC.`6960`.RevokedInfo(revocationTime: moment, revocationReason: .keyCompromise))
    }

    @Test
    func `The issuer answers good, revoked and unknown`() throws {
        #expect(try failure(of: Fixture.goodResponse) == nil)
        #expect(try isRevoked(try failure(of: Fixture.revokedResponse, for: Fixture.revokedCertificate, askedWith: Fixture.revokedRequest)))
        #expect(try failure(of: Fixture.unknownResponse, for: Fixture.unknownCertificate, askedWith: Fixture.unknownRequest) == .unknown)
    }

    @Test
    func `An allowed responder answers good, revoked and unknown`() throws {
        #expect(try failure(of: Fixture.delegatedGoodResponse) == nil)
        #expect(try isRevoked(try failure(of: Fixture.delegatedRevokedResponse, for: Fixture.revokedCertificate, askedWith: Fixture.revokedRequest)))
        #expect(try failure(of: Fixture.delegatedUnknownResponse, for: Fixture.unknownCertificate, askedWith: Fixture.unknownRequest) == .unknown)
    }

    @Test
    func `A signer named by the hash of its key is found`() throws {
        #expect(try failure(of: Fixture.byKeyResponse) == nil)
        #expect(try failure(of: Fixture.rootByKeyResponse) == nil)
    }

    @Test
    func `The accepted answer is the one for the certificate asked`() throws {
        let certID = try Fixture.certID(of: Fixture.goodCertificate)
        let acceptance = IETF.RFC.`6960`.Acceptance(
            of: certID,
            issuedBy: try Fixture.issuer(),
            nonce: try Fixture.nonce(of: Fixture.bothRequest),
            maximumAge: .seconds(864_000)
        )
        let basic = try #require(try Fixture.basic(Fixture.bothResponse))
        let answer = try acceptance.validate(basic, at: try Fixture.instant(24), hashing: sha1, verifying: verify)
        #expect(answer == basic.tbsResponseData.responses.first)
        #expect(answer.certID.identifies(sameCertificateAs: certID))
        #expect(
            try isRevoked(try failure(of: Fixture.bothResponse, for: Fixture.revokedCertificate, askedWith: Fixture.bothRequest))
        )
    }

    @Test
    func `A responder without the usage is refused`() throws {
        #expect(try failure(of: Fixture.unallowedResponse) == .responderUsage)
        #expect(try failure(of: Fixture.encipherResponse) == .responderUsage)
    }

    @Test
    func `A responder of another issuer is refused`() throws {
        #expect(try failure(of: Fixture.foreignResponse) == .responderCertificate(.signature(certificate: 0)))
    }

    @Test
    func `A responder whose certificate has ended is refused`() throws {
        let late = try Fixture.instant(24) + .seconds(21 * 366 * 86_400)
        let age: Duration = .seconds(22 * 366 * 86_400)
        let unlimited = IETF.RFC.`5280`.TrustAnchor(subject: try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.rootCertificate))
        #expect(
            try failure(of: Fixture.delegatedGoodResponse, at: late, maximumAge: age, issuer: unlimited)
                == .responderCertificate(.expired(certificate: 0))
        )
        #expect(try failure(of: Fixture.delegatedGoodResponse, at: late, maximumAge: age) == .responderCertificate(.anchorExpired))
    }

    @Test
    func `A responder that is not there is refused`() throws {
        #expect(try failure(of: Fixture.noCertificatesResponse) == .responder)
    }

    @Test
    func `An answer for another certificate is refused`() throws {
        #expect(try failure(of: Fixture.goodResponse, for: Fixture.revokedCertificate) == .certificate)
    }

    @Test
    func `An answer is refused outside its times`() throws {
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(31)) == .expired)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(23)) == .notYetValid)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(25), maximumAge: .seconds(86_400)) == .tooOld)
        #expect(try failure(of: Fixture.noNextUpdateResponse) == nil)
        #expect(try failure(of: Fixture.noNextUpdateResponse, at: try Fixture.instant(25), maximumAge: .seconds(86_400)) == .tooOld)
    }

    @Test
    func `The leeway widens the times at both ends`() throws {
        let day = Duration.seconds(86_400)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(31), leeway: day) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(23), leeway: day) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(25), maximumAge: day, leeway: day) == nil)
    }

    @Test
    func `The limits themselves are still accepted`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        let update = try #require(basic.tbsResponseData.responses.first?.thisUpdate)
        let start = try IETF.RFC.`5280`.Time.generalTime(update).instant
        let leeway = Duration.seconds(10)
        let age = Duration.seconds(100)
        #expect(try failure(of: Fixture.goodResponse, at: start - .seconds(10), leeway: leeway) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: start - .seconds(11), leeway: leeway) == .notYetValid)
        #expect(try failure(of: Fixture.goodResponse, at: start + .seconds(110), maximumAge: age, leeway: leeway) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: start + .seconds(111), maximumAge: age, leeway: leeway) == .tooOld)
    }

    @Test
    func `An answer whose update is no moment is refused`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        var data = basic.tbsResponseData
        data.responses[0].thisUpdate = try ISO.`8824`.`1`.GeneralizedTime(
            year: 2026,
            month: 12,
            day: 23,
            hours: 12,
            minutes: 0,
            seconds: 61,
            fractionalSeconds: 0
        )
        let response = try IETF.RFC.`6960`.BasicOCSPResponse(
            tbsResponseData: data,
            signatureAlgorithm: basic.signatureAlgorithm,
            signature: basic.signature
        )
        let acceptance = IETF.RFC.`6960`.Acceptance(
            of: try Fixture.certID(of: Fixture.goodCertificate),
            issuedBy: try Fixture.issuer(),
            nonce: nil,
            maximumAge: .seconds(864_000)
        )
        let instant = try Fixture.instant(24)
        #expect(throws: IETF.RFC.`6960`.Acceptance.Error.time) {
            try acceptance.validate(response, at: instant, hashing: sha1) { _, _, _, _ in true }
        }
    }

    @Test
    func `The largest and smallest durations are limits like any other`() throws {
        let most = Duration(attoseconds: .max)
        let least = Duration(attoseconds: .min)
        #expect(try failure(of: Fixture.goodResponse, maximumAge: most, leeway: most) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(31), maximumAge: most, leeway: .seconds(86_400)) == nil)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(23), leeway: most) == nil)
        #expect(try failure(of: Fixture.goodResponse, maximumAge: most, leeway: least) == .notYetValid)
        #expect(try failure(of: Fixture.goodResponse, at: try Fixture.instant(23), leeway: least) == .notYetValid)
        #expect(try failure(of: Fixture.goodResponse, maximumAge: least) == .tooOld)
    }

    @Test
    func `An answer ends at the moment of its next update`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        let next = try #require(basic.tbsResponseData.responses.first?.nextUpdate)
        let end = try IETF.RFC.`5280`.Time.generalTime(next).instant
        #expect(try failure(of: Fixture.goodResponse, at: end) == .expired)
        #expect(try failure(of: Fixture.goodResponse, at: end - .seconds(1)) == nil)
    }

    @Test
    func `A changed byte is refused`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        var data = basic.tbsResponseData
        data.responses[0].certID.serialNumber = IETF.RFC.`5280`.Certificate.SerialNumber(0x1002 as UInt16)
        let changed = try IETF.RFC.`6960`.BasicOCSPResponse(
            tbsResponseData: data,
            signatureAlgorithm: basic.signatureAlgorithm,
            signature: basic.signature,
            certs: basic.certs
        )
        let bytes = try derBytes(of: try IETF.RFC.`6960`.OCSPResponse(changed))
        #expect(zip(bytes, Fixture.goodResponse).filter { $0 != $1 }.count == 1)
        #expect(bytes.count == Fixture.goodResponse.count)
        #expect(try failure(of: bytes, for: Fixture.revokedCertificate) == .signature)
    }

    @Test
    func `A wrong or missing nonce is refused`() throws {
        #expect(try failure(of: Fixture.goodResponse, askedWith: Fixture.bothRequest) == .nonce)
        #expect(try failure(of: Fixture.plainResponse) == .nonceMissing)
        #expect(try failure(of: Fixture.plainResponse, askedWith: nil) == nil)
    }

    @Test
    func `A response without an answer is refused`() throws {
        #expect(try failure(of: [0x30, 0x03, 0x0a, 0x01, 0x03]) == .responseStatus(.tryLater))
        #expect(
            try failure(of: [0x30, 0x03, 0x0a, 0x01, 0x00]) == .malformed(.invalidASN1Object(reason: ""))
        )
        #expect(
            try failure(of: [0x30, 0x0d, 0x0a, 0x01, 0x00, 0xa0, 0x08, 0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x04, 0x00])
                == .responseType([1, 2, 3])
        )
    }

    @Test
    func `A successful response that holds no basic response is refused`() throws {
        let response = IETF.RFC.`6960`.OCSPResponse(
            responseStatus: .successful,
            responseBytes: IETF.RFC.`6960`.ResponseBytes(
                responseType: [1, 3, 6, 1, 5, 5, 7, 48, 1, 1],
                response: ISO.`8824`.`1`.OctetString(contentBytes: [0x30, 0x00])
            )
        )
        #expect(try failure(of: try derBytes(of: response)) == .malformed(.invalidASN1Object(reason: "")))
    }

    @Test
    func `A critical extension that is not known is refused`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        let critical = IETF.RFC.`5280`.Extension(extnID: [1, 2, 3], critical: true, extnValue: ISO.`8824`.`1`.OctetString(contentBytes: []))
        var whole = basic.tbsResponseData
        whole.responseExtensions.append(critical)
        var single = basic.tbsResponseData
        single.responses[0].singleExtensions = [critical]
        let acceptance = IETF.RFC.`6960`.Acceptance(
            of: try Fixture.certID(of: Fixture.goodCertificate),
            issuedBy: try Fixture.issuer(),
            nonce: nil,
            maximumAge: .seconds(864_000)
        )
        for data in [whole, single] {
            let response = try IETF.RFC.`6960`.BasicOCSPResponse(
                tbsResponseData: data,
                signatureAlgorithm: basic.signatureAlgorithm,
                signature: basic.signature
            )
            let instant = try Fixture.instant(24)
            #expect(throws: IETF.RFC.`6960`.Acceptance.Error.criticalExtension([1, 2, 3])) {
                try acceptance.validate(response, at: instant, hashing: sha1) { _, _, _, _ in true }
            }
        }
    }
}

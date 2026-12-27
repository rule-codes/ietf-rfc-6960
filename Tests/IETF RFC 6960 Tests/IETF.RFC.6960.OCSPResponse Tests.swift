import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite
struct `IETF.RFC.6960.OCSPResponse Tests` {
    @Test(arguments: [
        Fixture.goodResponse, Fixture.revokedResponse, Fixture.unknownResponse, Fixture.bothResponse, Fixture.plainResponse,
        Fixture.sha256Response, Fixture.delegatedGoodResponse, Fixture.byKeyResponse, Fixture.noCertificatesResponse,
        Fixture.noNextUpdateResponse,
    ])
    func `A response of openssl is written back to the same bytes`(bytes: [UInt8]) throws {
        #expect(try rewritten(bytes, as: IETF.RFC.`6960`.OCSPResponse.self) == bytes)
        let basic = try #require(try Fixture.basic(bytes))
        #expect(try derBytes(of: try IETF.RFC.`6960`.OCSPResponse(basic)) == bytes)
        #expect(try derBytes(of: basic.tbsResponseData) == basic.tbsResponseDataBytes)
    }

    @Test(
        arguments: [
            (0, .successful), (1, .malformedRequest), (2, .internalError), (3, .tryLater), (5, .sigRequired),
            (6, .unauthorized),
        ] as [(UInt8, IETF.RFC.`6960`.OCSPResponseStatus)]
    )
    func `Each status is read and written`(value: UInt8, status: IETF.RFC.`6960`.OCSPResponseStatus) throws {
        let bytes: [UInt8] = [0x30, 0x03, 0x0a, 0x01, value]
        let response = IETF.RFC.`6960`.OCSPResponse(responseStatus: status)
        #expect(try IETF.RFC.`6960`.OCSPResponse(derEncoded: bytes) == response)
        #expect(try derBytes(of: response) == bytes)
    }

    @Test(arguments: [4, 7] as [UInt8])
    func `A status that is not defined is refused`(value: UInt8) {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.OCSPResponse(derEncoded: [0x30, 0x03, 0x0a, 0x01, value])
        }
    }

    @Test
    func `A basic response without content is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.invalidASN1Object(reason: "")) {
            try IETF.RFC.`6960`.BasicOCSPResponse(derEncoded: [0x30, 0x00])
        }
    }

    @Test
    func `A version other than the first is named as the fault`() {
        #expect(throws: ISO.`8824`.`1`.Error.invalidASN1Object(reason: "")) {
            try IETF.RFC.`6960`.ResponseData(derEncoded: [0x30, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x01])
        }
    }

    @Test
    func `The extensions of one answer are written under tag 1`() throws {
        let basic = try #require(try Fixture.basic(Fixture.goodResponse))
        var answer = try #require(basic.tbsResponseData.responses.first)
        answer.singleExtensions = [
            IETF.RFC.`5280`.Extension(extnID: [1, 2, 3], critical: false, extnValue: ISO.`8824`.`1`.OctetString(contentBytes: []))
        ]
        let bytes = try derBytes(of: answer)
        #expect(bytes.suffix(12) == [0xa1, 0x0a, 0x30, 0x08, 0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x04, 0x00])
        #expect(try IETF.RFC.`6960`.SingleResponse(derEncoded: bytes) == answer)
    }
}

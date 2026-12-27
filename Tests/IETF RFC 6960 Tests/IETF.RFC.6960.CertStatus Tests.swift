import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite
struct `IETF.RFC.6960.CertStatus Tests` {
    @Test
    func `Each answer of openssl is read`() throws {
        let moment = try ISO.`8824`.`1`.GeneralizedTime(year: 2026, month: 12, day: 1, hours: 12, minutes: 0, seconds: 0, fractionalSeconds: 0)
        let revoked = IETF.RFC.`6960`.CertStatus.revoked(
            IETF.RFC.`6960`.RevokedInfo(revocationTime: moment, revocationReason: .keyCompromise)
        )
        #expect(try Fixture.basic(Fixture.goodResponse)?.tbsResponseData.responses.map(\.certStatus) == [.good])
        #expect(try Fixture.basic(Fixture.bothResponse)?.tbsResponseData.responses.map(\.certStatus) == [.good, revoked])
        #expect(try Fixture.basic(Fixture.unknownResponse)?.tbsResponseData.responses.map(\.certStatus) == [.unknown])
    }

    @Test
    func `A revocation without a reason is read and written`() throws {
        let moment = try ISO.`8824`.`1`.GeneralizedTime(year: 2026, month: 12, day: 1, hours: 12, minutes: 0, seconds: 0, fractionalSeconds: 0)
        let status = IETF.RFC.`6960`.CertStatus.revoked(IETF.RFC.`6960`.RevokedInfo(revocationTime: moment))
        let bytes: [UInt8] = [0xa1, 0x11, 0x18, 0x0f] + Array("20261201120000Z".utf8)
        #expect(try derBytes(of: status) == bytes)
        #expect(try IETF.RFC.`6960`.CertStatus(derEncoded: bytes) == status)
    }

    @Test(arguments: [[0x80, 0x01, 0x00], [0x83, 0x00], [0x05, 0x00]] as [[UInt8]])
    func `Another choice, or a good with content, is refused`(bytes: [UInt8]) {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.CertStatus(derEncoded: bytes)
        }
    }

    @Test
    func `Revocation details stand on their own as a sequence`() throws {
        let moment = try ISO.`8824`.`1`.GeneralizedTime(year: 2026, month: 12, day: 1, hours: 12, minutes: 0, seconds: 0, fractionalSeconds: 0)
        let info = IETF.RFC.`6960`.RevokedInfo(revocationTime: moment, revocationReason: .keyCompromise)
        let bytes: [UInt8] = [0x30, 0x16, 0x18, 0x0f] + Array("20261201120000Z".utf8) + [0xa0, 0x03, 0x0a, 0x01, 0x01]
        #expect(try derBytes(of: info) == bytes)
        #expect(try IETF.RFC.`6960`.RevokedInfo(derEncoded: bytes) == info)
    }
}

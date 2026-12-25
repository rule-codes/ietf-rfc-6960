import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import ISO_8825_1
import Testing

@Suite
struct `IETF.RFC.6960.ResponderID Tests` {
    @Test
    func `A responder is named by its name or by the hash of its key`() throws {
        let issuer = try Fixture.issuer()
        let other = try #require(IETF.RFC.`5280`.TrustAnchor(try IETF.RFC.`5280`.Certificate(derEncoded: Fixture.otherCertificate)))
        let byName = try #require(try Fixture.basic(Fixture.goodResponse)).tbsResponseData.responderID
        let byKey = try #require(try Fixture.basic(Fixture.rootByKeyResponse)).tbsResponseData.responderID
        #expect(byName == .byName(issuer.name))
        for responderID in [byName, byKey] {
            #expect(responderID.identifies(issuer, hashing: sha1))
            #expect(!responderID.identifies(other, hashing: sha1))
        }
    }

    @Test
    func `Another choice is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.ResponderID(derEncoded: [0xa3, 0x02, 0x04, 0x00])
        }
    }
}

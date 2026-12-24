import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import Testing

@Suite
struct `IETF.RFC.6960.Nonce Tests` {
    @Test
    func `A nonce is an octet string inside its extension`() throws {
        let nonce = IETF.RFC.`6960`.Nonce(bytes: [1, 2, 3])
        let made = try nonce.makeExtension()
        #expect(made.extnID == IETF.RFC.`6960`.Nonce.extensionID)
        #expect(Array(made.extnValue.bytes) == [0x04, 0x03, 1, 2, 3])
        #expect(try IETF.RFC.`6960`.Nonce(made) == nonce)
    }

    private func isRefused(_ content: ArraySlice<UInt8>, as identifier: ISO.`8824`.`1`.ObjectIdentifier) -> Bool {
        let `extension` = IETF.RFC.`5280`.Extension(
            extnID: identifier,
            critical: false,
            extnValue: ISO.`8824`.`1`.OctetString(contentBytes: content)
        )
        do throws(ISO.`8824`.`1`.Error) {
            _ = try IETF.RFC.`6960`.Nonce(`extension`)
            return false
        } catch {
            return true
        }
    }

    @Test
    func `Another extension, or bare bytes, is refused`() {
        #expect(!isRefused([0x04, 0x01, 0x09], as: IETF.RFC.`6960`.Nonce.extensionID))
        #expect(isRefused([0x04, 0x01, 0x09], as: [1, 2, 3]))
        #expect(isRefused([1, 2, 3], as: IETF.RFC.`6960`.Nonce.extensionID))
    }
}

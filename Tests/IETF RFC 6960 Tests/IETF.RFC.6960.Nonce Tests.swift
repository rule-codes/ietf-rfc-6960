import IETF_RFC_5280
import IETF_RFC_6960
import ISO_8824_1
import Testing

@Suite
struct `IETF.RFC.6960.Nonce Tests` {
    @Test
    func `A nonce is an octet string inside its extension`() throws {
        let nonce = try IETF.RFC.`6960`.Nonce(bytes: [1, 2, 3])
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

    @Test(arguments: [1, 128])
    func `A nonce of 1 to 128 octets is taken`(count: Int) throws {
        let nonce = try IETF.RFC.`6960`.Nonce(bytes: ArraySlice(repeating: 7, count: count))
        #expect(try IETF.RFC.`6960`.Nonce(try nonce.makeExtension()) == nonce)
    }

    @Test(arguments: [0, 129])
    func `A nonce of no octets, or of more than 128, is refused`(count: Int) {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`6960`.Nonce(bytes: ArraySlice(repeating: 7, count: count))
        }
        let content: [UInt8] = [0x04, 0x81, UInt8(count)] + Array(repeating: 7, count: count)
        #expect(isRefused(ArraySlice(count < 128 ? [0x04, UInt8(count)] : content), as: IETF.RFC.`6960`.Nonce.extensionID))
    }
}

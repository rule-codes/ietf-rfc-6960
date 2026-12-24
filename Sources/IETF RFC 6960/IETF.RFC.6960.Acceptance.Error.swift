public import IETF_RFC_5280
public import ISO_8824_1

extension IETF.RFC.`6960`.Acceptance {
    @frozen public enum Error: Swift.Error, Hashable {
        case responseStatus(IETF.RFC.`6960`.OCSPResponseStatus)
        case responseType(ISO.`8824`.`1`.ObjectIdentifier)
        case malformed(ISO.`8824`.`1`.Error)
        case responder
        case signature
        case responderCertificate(IETF.RFC.`5280`.Path.Error)
        case responderUsage
        case criticalExtension(ISO.`8824`.`1`.ObjectIdentifier)
        case nonceMissing
        case nonce
        case certificate
        case time
        case notYetValid
        case tooOld
        case expired
        case revoked(IETF.RFC.`6960`.RevokedInfo)
        case unknown
    }
}

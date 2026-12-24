public import ISO_8824_1

extension IETF.RFC.`6960`.CertID {
    @frozen public enum Error: Swift.Error, Hashable {
        case issuer
        case malformed(ISO.`8824`.`1`.Error)
    }
}

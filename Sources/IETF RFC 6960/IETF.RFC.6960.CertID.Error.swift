public import ISO_8824

extension IETF.RFC.`6960`.CertID {
    @frozen public enum Error: Swift.Error, Hashable {
        case issuer
        case malformed(ISO.`8824`.Error)
    }
}

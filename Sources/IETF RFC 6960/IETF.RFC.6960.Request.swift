public import IETF_RFC_5280
public import ISO_8824
public import ISO_8825

extension IETF.RFC.`6960` {
    @frozen public struct Request: Hashable {
        public var reqCert: IETF.RFC.`6960`.CertID

        public var singleRequestExtensions: [IETF.RFC.`5280`.Extension]

        public init(reqCert: IETF.RFC.`6960`.CertID, singleRequestExtensions: [IETF.RFC.`5280`.Extension] = []) {
            self.reqCert = reqCert
            self.singleRequestExtensions = singleRequestExtensions
        }
    }
}

extension IETF.RFC.`6960`.Request: ISO.`8825`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.Node, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        self = try ISO.`8825`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> Self in
            let reqCert = try IETF.RFC.`6960`.CertID(derEncoded: &nodes)
            let singleRequestExtensions = try ISO.`8825`.DER.extensions(&nodes, tagNumber: 0)
            return Self(reqCert: reqCert, singleRequestExtensions: singleRequestExtensions)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.DER.Serializer, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.DER.Serializer) throws(ISO.`8824`.Error) in
            try coder.serialize(self.reqCert)
            try coder.serialize(extensions: self.singleRequestExtensions, tagNumber: 0)
        }
    }
}

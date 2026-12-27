internal import Addition
public import IETF_RFC_5280
public import ISO_8824_1
internal import ISO_8825_1
public import Time

extension IETF.RFC.`6960` {
    @frozen public struct Acceptance: Hashable {
        public var certID: IETF.RFC.`6960`.CertID

        public var issuer: IETF.RFC.`5280`.TrustAnchor

        public var nonce: IETF.RFC.`6960`.Nonce?

        public var maximumAge: Duration

        public var leeway: Duration

        public init(
            of certID: IETF.RFC.`6960`.CertID,
            issuedBy issuer: IETF.RFC.`5280`.TrustAnchor,
            nonce: IETF.RFC.`6960`.Nonce?,
            maximumAge: Duration,
            leeway: Duration = .zero
        ) {
            self.certID = certID
            self.issuer = issuer
            self.nonce = nonce
            self.maximumAge = maximumAge
            self.leeway = leeway
        }
    }
}

extension IETF.RFC.`6960`.Acceptance {
    @discardableResult
    public func validate(
        _ response: IETF.RFC.`6960`.OCSPResponse,
        at instant: Time.Instant,
        hashing sha1: ([UInt8]) -> [UInt8],
        verifying signature: (_ signed: [UInt8], _ algorithm: IETF.RFC.`5280`.AlgorithmIdentifier, _ signature: ISO.`8824`.`1`.BitString, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool
    ) throws(Error) -> IETF.RFC.`6960`.SingleResponse {
        guard response.responseStatus == .successful else {
            throw .responseStatus(response.responseStatus)
        }
        guard let responseBytes = response.responseBytes else {
            throw .malformed(ISO.`8824`.`1`.Error.invalidASN1Object(reason: "A successful OCSPResponse carries responseBytes"))
        }
        guard responseBytes.responseType == ISO.`8824`.`1`.ObjectIdentifier.OCSP.basicResponse else {
            throw .responseType(responseBytes.responseType)
        }
        let basicResponse = try Self.decoded { () throws(ISO.`8824`.`1`.Error) in
            try IETF.RFC.`6960`.BasicOCSPResponse(derEncoded: responseBytes.response.bytes)
        }
        return try self.validate(basicResponse, at: instant, hashing: sha1, verifying: signature)
    }

    @discardableResult
    public func validate(
        _ response: IETF.RFC.`6960`.BasicOCSPResponse,
        at instant: Time.Instant,
        hashing sha1: ([UInt8]) -> [UInt8],
        verifying signature: (_ signed: [UInt8], _ algorithm: IETF.RFC.`5280`.AlgorithmIdentifier, _ signature: ISO.`8824`.`1`.BitString, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool
    ) throws(Error) -> IETF.RFC.`6960`.SingleResponse {
        try self.checkResponder(of: response, at: instant, hashing: sha1, verifying: signature)
        try Self.checkCriticality(of: response.tbsResponseData.responseExtensions)
        try self.checkNonce(in: response.tbsResponseData.responseExtensions)
        let answers = response.tbsResponseData.responses.filter { $0.certID.identifies(sameCertificateAs: self.certID) }
        guard let answer = answers.first else {
            throw .certificate
        }
        for answer in answers {
            try Self.checkCriticality(of: answer.singleExtensions)
            try self.checkTimes(of: answer, at: instant)
            switch answer.certStatus {
            case .good: continue
            case .revoked(let info): throw .revoked(info)
            case .unknown: throw .unknown
            }
        }
        return answer
    }
}

extension IETF.RFC.`6960`.Acceptance {
    private func checkResponder(
        of response: IETF.RFC.`6960`.BasicOCSPResponse,
        at instant: Time.Instant,
        hashing sha1: ([UInt8]) -> [UInt8],
        verifying signature: ([UInt8], IETF.RFC.`5280`.AlgorithmIdentifier, ISO.`8824`.`1`.BitString, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool
    ) throws(Error) {
        let responderID = response.tbsResponseData.responderID
        let isIssuer = responderID.identifies(self.issuer, hashing: sha1)
        if isIssuer,
            signature(response.tbsResponseDataBytes, response.signatureAlgorithm, response.signature, self.issuer.subjectPublicKeyInfo)
        {
            return
        }
        let candidates = (response.certs ?? []).filter { responderID.identifies(IETF.RFC.`5280`.TrustAnchor(subject: $0), hashing: sha1) }
        guard isIssuer || !candidates.isEmpty else {
            throw .responder
        }
        let responder = candidates.first { candidate in
            signature(
                response.tbsResponseDataBytes,
                response.signatureAlgorithm,
                response.signature,
                candidate.tbsCertificate.subjectPublicKeyInfo
            )
        }
        guard let responder else {
            throw .signature
        }
        let time = try Self.decoded { () throws(ISO.`8824`.`1`.Error) in try IETF.RFC.`5280`.Time(instant) }
        do throws(IETF.RFC.`5280`.Path.Error) {
            try IETF.RFC.`5280`.Path([responder]).validate(from: self.issuer, at: time) { certificate, key in
                signature(certificate.tbsCertificateBytes, certificate.signatureAlgorithm, certificate.signatureValue, key)
            }
        } catch {
            throw .responderCertificate(error)
        }
        try Self.checkUsage(of: responder)
    }

    private static func checkUsage(of responder: IETF.RFC.`5280`.Certificate) throws(Error) {
        let designated = try Self.decoded { () throws(ISO.`8824`.`1`.Error) in
            try responder.designates(IETF.RFC.`5280`.ExtendedKeyUsage.ID.ocspSigning)
        }
        guard designated else {
            throw .responderUsage
        }
    }

    private static func checkCriticality(of extensions: [IETF.RFC.`5280`.Extension]) throws(Error) {
        for `extension` in extensions where `extension`.critical && `extension`.extnID != IETF.RFC.`6960`.Nonce.extensionID {
            throw .criticalExtension(`extension`.extnID)
        }
    }

    private func checkNonce(in extensions: [IETF.RFC.`5280`.Extension]) throws(Error) {
        guard let nonce = self.nonce else { return }
        guard let answered = extensions.first(where: { $0.extnID == IETF.RFC.`6960`.Nonce.extensionID }) else {
            throw .nonceMissing
        }
        guard try Self.decoded({ () throws(ISO.`8824`.`1`.Error) in try IETF.RFC.`6960`.Nonce(answered) }) == nonce else {
            throw .nonce
        }
    }

    private func checkTimes(of answer: IETF.RFC.`6960`.SingleResponse, at instant: Time.Instant) throws(Error) {
        let age = instant - (try Self.instant(of: answer.thisUpdate))
        guard Self.sum(age, self.leeway) >= .zero else {
            throw .notYetValid
        }
        guard age <= Self.sum(self.maximumAge, self.leeway) else {
            throw .tooOld
        }
        guard let nextUpdate = answer.nextUpdate else { return }
        guard instant - (try Self.instant(of: nextUpdate)) < self.leeway else {
            throw .expired
        }
    }

    private static func sum(_ lhs: Duration, _ rhs: Duration) -> Duration {
        Duration(attoseconds: Addition.saturating(lhs.attoseconds, rhs.attoseconds))
    }

    private static func instant(of time: ISO.`8824`.`1`.GeneralizedTime) throws(Error) -> Time.Instant {
        do throws(Time.Instant.Error) {
            return try IETF.RFC.`5280`.Time.generalTime(time).instant
        } catch {
            throw .time
        }
    }

    private static func decoded<Value>(_ body: () throws(ISO.`8824`.`1`.Error) -> Value) throws(Error) -> Value {
        do throws(ISO.`8824`.`1`.Error) {
            return try body()
        } catch {
            throw .malformed(error)
        }
    }
}

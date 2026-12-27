#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_5280
    import IETF_RFC_6960
    import ISO_8824_1
    import ISO_8825_1
    import Testing
    import Time

    extension Allocations {
        private static func certID() -> IETF.RFC.`6960`.CertID {
            IETF.RFC.`6960`.CertID(
                hashAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 14, 3, 2, 26]),
                issuerNameHash: ISO.`8824`.`1`.OctetString(contentBytes: [1]),
                issuerKeyHash: ISO.`8824`.`1`.OctetString(contentBytes: [2]),
                serialNumber: IETF.RFC.`5280`.Certificate.SerialNumber(bytes: [3])
            )
        }

        private static func acceptance() throws -> IETF.RFC.`6960`.Acceptance {
            let name = IETF.RFC.`5280`.Name([
                IETF.RFC.`5280`.RelativeDistinguishedName([
                    IETF.RFC.`5280`.AttributeTypeAndValue(
                        type: [2, 5, 4, 3],
                        value: try ISO.`8825`.`1`.`Any`(erasing: ISO.`8824`.`1`.UTF8String("a"))
                    )
                ])
            ])
            let key = IETF.RFC.`5280`.SubjectPublicKeyInfo(
                algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 2, 3]),
                subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: [1])
            )
            return IETF.RFC.`6960`.Acceptance(
                of: Self.certID(),
                issuedBy: IETF.RFC.`5280`.TrustAnchor(name: name, subjectPublicKeyInfo: key),
                nonce: nil,
                maximumAge: .seconds(60),
                leeway: .seconds(1)
            )
        }

        private static func response(to acceptance: IETF.RFC.`6960`.Acceptance) throws -> IETF.RFC.`6960`.BasicOCSPResponse {
            let update = try ISO.`8824`.`1`.GeneralizedTime(year: 1970, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
            let next = try ISO.`8824`.`1`.GeneralizedTime(year: 1970, month: 1, day: 2, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
            return try IETF.RFC.`6960`.BasicOCSPResponse(
                tbsResponseData: IETF.RFC.`6960`.ResponseData(
                    responderID: .byName(acceptance.issuer.name),
                    producedAt: update,
                    responses: [
                        IETF.RFC.`6960`.SingleResponse(certID: acceptance.certID, certStatus: .good, thisUpdate: update, nextUpdate: next)
                    ]
                ),
                signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 2, 3]),
                signature: try ISO.`8824`.`1`.BitString(bytes: [1])
            )
        }

        // CEILING: The answers for the certificate asked are gathered in one array.
        @Test
        func `validate(_:at:hashing:verifying:) of a basic response`() throws {
            let acceptance = try Self.acceptance()
            let response = try Self.response(to: acceptance)
            let instant = Time.Instant(secondsSinceUnixEpoch: 30)
            #expect(try acceptance.validate(response, at: instant, hashing: { $0 }, verifying: { _, _, _, _ in true }) == response.tbsResponseData.responses.first)
            Self.record(
                "IETF.RFC.`6960`.Acceptance.validate(_: IETF.RFC.`6960`.BasicOCSPResponse, at: Time.Instant, hashing: ([UInt8]) -> [UInt8], verifying: (_ signed: [UInt8], _ algorithm: IETF.RFC.`5280`.AlgorithmIdentifier, _ signature: ISO.`8824`.`1`.BitString, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool)",
                expected: 1
            ) {
                do throws(IETF.RFC.`6960`.Acceptance.Error) {
                    Benchmark.consume(try acceptance.validate(response, at: instant, hashing: { $0 }, verifying: { _, _, _, _ in true }))
                } catch {}
            }
        }

        // CEILING: The basic response is read from its encoding into the arrays its values keep, then checked as above.
        @Test
        func `validate(_:at:hashing:verifying:) of a whole response`() throws {
            let acceptance = try Self.acceptance()
            let response = try IETF.RFC.`6960`.OCSPResponse(try Self.response(to: acceptance))
            let instant = Time.Instant(secondsSinceUnixEpoch: 30)
            #expect(try acceptance.validate(response, at: instant, hashing: { $0 }, verifying: { _, _, _, _ in true }).certStatus == .good)
            Self.record(
                "IETF.RFC.`6960`.Acceptance.validate(_: IETF.RFC.`6960`.OCSPResponse, at: Time.Instant, hashing: ([UInt8]) -> [UInt8], verifying: (_ signed: [UInt8], _ algorithm: IETF.RFC.`5280`.AlgorithmIdentifier, _ signature: ISO.`8824`.`1`.BitString, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool)",
                expected: 13
            ) {
                do throws(IETF.RFC.`6960`.Acceptance.Error) {
                    Benchmark.consume(try acceptance.validate(response, at: instant, hashing: { $0 }, verifying: { _, _, _, _ in true }))
                } catch {}
            }
        }
    }
#endif

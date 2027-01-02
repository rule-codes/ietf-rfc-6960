# ietf-rfc-6960

An independent implementation of IETF RFC 6960. Not affiliated with, endorsed by or certified by the IETF.

RFC 6960: the Online Certificate Status Protocol.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Only this package's own tests cover it: no public test program and no public test data does.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-6960", branch: "main")`
- `.product(name: "IETF RFC 6960", package: "ietf-rfc-6960")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 6960` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_6960

- `IETF.RFC.6960` (enum)
- `IETF.RFC.6960.Acceptance` (struct)
- `IETF.RFC.6960.Acceptance.Error` (enum)
- `IETF.RFC.6960.BasicOCSPResponse` (struct)
- `IETF.RFC.6960.CertID` (struct)
- `IETF.RFC.6960.CertID.Error` (enum)
- `IETF.RFC.6960.CertStatus` (enum)
- `IETF.RFC.6960.Nonce` (struct)
- `IETF.RFC.6960.OCSPRequest` (struct)
- `IETF.RFC.6960.OCSPResponse` (struct)
- `IETF.RFC.6960.OCSPResponseStatus` (enum)
- `IETF.RFC.6960.Request` (struct)
- `IETF.RFC.6960.ResponderID` (enum)
- `IETF.RFC.6960.ResponseBytes` (struct)
- `IETF.RFC.6960.ResponseData` (struct)
- `IETF.RFC.6960.RevokedInfo` (struct)
- `IETF.RFC.6960.Signature` (struct)
- `IETF.RFC.6960.SingleResponse` (struct)
- `IETF.RFC.6960.TBSRequest` (struct)

## Later documents

- Follows RFC 9654: Section 2.1: a nonce is 1 to 128 octets, and a requester's nonce has at least 32.

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).

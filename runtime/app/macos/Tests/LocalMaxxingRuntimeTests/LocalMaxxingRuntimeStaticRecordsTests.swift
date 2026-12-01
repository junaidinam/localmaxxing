import CryptoKit
import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeStaticRecordsTests: XCTestCase {
    private func signedCandidate() throws -> [String: Any] {
        let key = Curve25519.Signing.PrivateKey()
        let request = Data("bounded static package signing request".utf8)
        let publicKey = key.publicKey.rawRepresentation
        return [
            "bridge_client_path": "content/static/lmx-client.js",
            "bridge_client_sha256": String(repeating: "a", count: 64),
            "capability_manifest_sha256": String(repeating: "b", count: 64),
            "minimum_runtime_version": "0.1.0",
            "publisher_identity_sha256": LocalMaxxingRuntimeStaticRecordsActivation.digest(publicKey),
            "signing_request_sha256": LocalMaxxingRuntimeStaticRecordsActivation.digest(request),
            "signing_request_canonical_base64": request.base64EncodedString(),
            "publisher_public_key_base64": publicKey.base64EncodedString(),
            "signature_base64": try key.signature(for: request).base64EncodedString(),
            "data_mode": "runtime-static-records-v1", "data_schema_version": 1,
            "migration_policy": "forward-only-json-v1"
        ]
    }

    private func decode(_ value: [String: Any]) throws -> LocalMaxxingRuntimeStaticRecordsActivation {
        try JSONDecoder().decode(LocalMaxxingRuntimeStaticRecordsActivation.self,
            from: JSONSerialization.data(withJSONObject: value))
    }

    func testNativeEd25519VerificationAcceptsExactRequest() throws {
        XCTAssertTrue(try decode(signedCandidate()).signatureIsValid)
    }

    func testNativeVerificationRejectsChangedSignaturePublisherAndRequest() throws {
        let original = try signedCandidate()
        for (field, value) in [
            "signature_base64": Data(repeating: 0, count: 64).base64EncodedString(),
            "publisher_identity_sha256": String(repeating: "f", count: 64),
            "signing_request_sha256": String(repeating: "f", count: 64),
            "signing_request_canonical_base64": Data("changed".utf8).base64EncodedString(),
            "publisher_public_key_base64": Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()
        ] {
            var changed = original
            changed[field] = value
            XCTAssertFalse(try decode(changed).signatureIsValid, field)
        }
    }

    func testNativeVerificationBoundsFramesAndKeySizes() throws {
        let original = try signedCandidate()
        for (field, value) in [
            "signature_base64": Data(repeating: 0, count: 65).base64EncodedString(),
            "publisher_public_key_base64": Data(repeating: 0, count: 31).base64EncodedString(),
            "signing_request_canonical_base64": Data(repeating: 0, count: 65_537).base64EncodedString()
        ] {
            var changed = original
            changed[field] = value
            XCTAssertFalse(try decode(changed).signatureIsValid, field)
        }
    }
}

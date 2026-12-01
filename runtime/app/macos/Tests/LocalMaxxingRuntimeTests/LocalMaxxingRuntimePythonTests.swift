import CryptoKit
import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimePythonTests: XCTestCase {
    func testNativeVerifierAcceptsOnlyExactEd25519Candidate() throws {
        let key = Curve25519.Signing.PrivateKey()
        let request = Data(#"{"package_identity_sha256":"abc","schema_version":1}"#.utf8)
        let signature = try key.signature(for: request)
        let candidate = pythonCandidate(
            request: request,
            publicKey: key.publicKey.rawRepresentation,
            signature: signature
        )

        XCTAssertTrue(
            LocalMaxxingRuntimePythonAdmissionVerifier.signatureIsValid(candidate)
        )
        let changed = pythonCandidate(
            request: request + Data("x".utf8),
            publicKey: key.publicKey.rawRepresentation,
            signature: signature
        )
        XCTAssertFalse(
            LocalMaxxingRuntimePythonAdmissionVerifier.signatureIsValid(changed)
        )
    }

    func testInjectedBridgeIsSessionBoundAndExposesOneMethod() {
        let source = LocalMaxxingRuntimeBridge.source(
            sessionID: "python-session-11111111-1111-1111-1111-111111111111"
        )

        XCTAssertTrue(source.contains("Object.defineProperty(window, \"lmx\""))
        XCTAssertTrue(source.contains("method !== \"handler.invoke.v1\""))
        XCTAssertTrue(source.contains("files.select.v1"))
        XCTAssertTrue(source.contains("schema_version: 1"))
        XCTAssertTrue(source.contains("python-session-11111111"))
        XCTAssertFalse(source.contains("shell"))
        XCTAssertFalse(source.contains("filesystem"))
        XCTAssertFalse(source.contains("runPython"))
    }

    func testQualificationFlagCannotExistWithoutClosedUseProof() {
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeLaunchProbe(arguments: [
                LocalMaxxingRuntimeLaunchProbe.pythonQualificationArgument
            ])
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeLaunchProbe.documentArguments([
                LocalMaxxingRuntimeLaunchProbe.pythonQualificationArgument,
                "/tmp/Example.lmxapp",
            ]),
            ["/tmp/Example.lmxapp"]
        )
    }

    func testRuntimeDigestIgnoresOnlyReplaceableMachOSignature() {
        let first = signedMachO(
            code: Data("same-runtime-code".utf8),
            signature: Data("signature-one".utf8)
        )
        let resigned = signedMachO(
            code: Data("same-runtime-code".utf8),
            signature: Data("different-signature-payload".utf8)
        )
        let changed = signedMachO(
            code: Data("changed-runtime-code".utf8),
            signature: Data("signature-one".utf8)
        )

        XCTAssertEqual(
            LocalMaxxingRuntimePythonAdmissionVerifier
                .signatureIndependentExecutableSHA256(first),
            LocalMaxxingRuntimePythonAdmissionVerifier
                .signatureIndependentExecutableSHA256(resigned)
        )
        XCTAssertNotEqual(
            LocalMaxxingRuntimePythonAdmissionVerifier
                .signatureIndependentExecutableSHA256(first),
            LocalMaxxingRuntimePythonAdmissionVerifier
                .signatureIndependentExecutableSHA256(changed)
        )
    }

    private func pythonCandidate(
        request: Data,
        publicKey: Data,
        signature: Data
    ) -> LocalMaxxingRuntimePythonHandlerActivation {
        LocalMaxxingRuntimePythonHandlerActivation(
            handlerEntryPath: "handler/main.py",
            handlerSourcePaths: ["handler/application.py"],
            handlerMethods: ["project.initialize"],
            requiredPythonModules: ["json"],
            requiredRuntimeServices: ["handler.invoke.v1"],
            fileGrants: [],
            bridgeProfile: "window-lmx-call-v1",
            bridgeClientPath: "lmx-client.js",
            bridgeClientSHA256: String(repeating: "a", count: 64),
            helperTransport: "bounded-ipc-v1",
            helperNetworkPolicy: "none",
            pythonCapabilityManifestSHA256: String(repeating: "b", count: 64),
            minimumRuntimeVersion: "0.1.0",
            publisherIdentitySHA256: SHA256.hash(data: publicKey).hexString,
            adoptionPolicy: "per-install-or-explicit-adoption-v1",
            signatureAlgorithm: "ed25519-v1",
            signingRequestSHA256: SHA256.hash(data: request).hexString,
            signingRequestCanonicalBase64: request.base64EncodedString(),
            publisherPublicKeyBase64: publicKey.base64EncodedString(),
            signatureBase64: signature.base64EncodedString(),
            dataMode: "runtime-sqlite-v1",
            migrationPolicy: "forward-only-transactional-v1"
        )
    }

    private func signedMachO(code: Data, signature: Data) -> Data {
        var result = Data()
        func appendUInt32(_ value: UInt32) {
            var littleEndian = value.littleEndian
            withUnsafeBytes(of: &littleEndian) {
                result.append(contentsOf: $0)
            }
        }
        func appendUInt64(_ value: UInt64) {
            var littleEndian = value.littleEndian
            withUnsafeBytes(of: &littleEndian) {
                result.append(contentsOf: $0)
            }
        }
        appendUInt32(0xfeedfacf)
        appendUInt32(0x0100000c)
        appendUInt32(0)
        appendUInt32(2)
        appendUInt32(2)
        appendUInt32(88)
        appendUInt32(0)
        appendUInt32(0)
        let signatureOffset = UInt32(32 + 88 + code.count)
        appendUInt32(0x19)
        appendUInt32(72)
        result.append(Data("__LINKEDIT".utf8))
        result.append(Data(repeating: 0, count: 6))
        appendUInt64(0)
        appendUInt64(UInt64(signature.count))
        appendUInt64(UInt64(signatureOffset))
        appendUInt64(UInt64(signature.count))
        appendUInt32(1)
        appendUInt32(1)
        appendUInt32(0)
        appendUInt32(0)
        appendUInt32(0x1d)
        appendUInt32(16)
        appendUInt32(signatureOffset)
        appendUInt32(UInt32(signature.count))
        result.append(code)
        result.append(signature)
        return result
    }
}

private extension Digest {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

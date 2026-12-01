import CryptoKit
import Foundation

struct LocalMaxxingRuntimeStaticRecordsActivation: Decodable, Equatable, Sendable {
    let bridgeClientPath: String
    let bridgeClientSHA256: String
    let capabilityManifestSHA256: String
    let minimumRuntimeVersion: String
    let publisherIdentitySHA256: String
    let signingRequestSHA256: String
    let signingRequestCanonicalBase64: String
    let publisherPublicKeyBase64: String
    let signatureBase64: String
    let dataMode: String
    let dataSchemaVersion: Int
    let migrationPolicy: String
    enum CodingKeys: String, CodingKey {
        case bridgeClientPath = "bridge_client_path", bridgeClientSHA256 = "bridge_client_sha256"
        case capabilityManifestSHA256 = "capability_manifest_sha256", minimumRuntimeVersion = "minimum_runtime_version"
        case publisherIdentitySHA256 = "publisher_identity_sha256", signingRequestSHA256 = "signing_request_sha256"
        case signingRequestCanonicalBase64 = "signing_request_canonical_base64", publisherPublicKeyBase64 = "publisher_public_key_base64"
        case signatureBase64 = "signature_base64", dataMode = "data_mode"
        case dataSchemaVersion = "data_schema_version", migrationPolicy = "migration_policy"
    }

    var signatureIsValid: Bool {
        guard let request = Data(base64Encoded: signingRequestCanonicalBase64), request.count <= 65_536,
              let key = Data(base64Encoded: publisherPublicKeyBase64), key.count == 32,
              let signature = Data(base64Encoded: signatureBase64), signature.count == 64,
              Self.digest(request) == signingRequestSHA256, Self.digest(key) == publisherIdentitySHA256,
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: key) else { return false }
        return publicKey.isValidSignature(signature, for: request)
    }

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

import AppKit
import CoreFoundation
import CryptoKit
import Darwin
import Foundation
import WebKit

enum LocalMaxxingRuntimeUsePhase: String, CaseIterable, Sendable {
    case first
    case reopen
}

struct LocalMaxxingRuntimeUseRequest: Equatable, Sendable {
    let planPath: String
    let planTransportSHA256: String
    let proofPath: String
    let phase: LocalMaxxingRuntimeUsePhase
    let fixturePaths: [String: String]

    init(
        planPath: String,
        planTransportSHA256: String,
        proofPath: String,
        phase: LocalMaxxingRuntimeUsePhase,
        fixturePaths: [String: String] = [:]
    ) {
        self.planPath = planPath
        self.planTransportSHA256 = planTransportSHA256
        self.proofPath = proofPath
        self.phase = phase
        self.fixturePaths = fixturePaths
    }
}

enum LocalMaxxingRuntimeUseError: String, Error, Equatable, LocalizedError {
    case planUnavailable = "use_plan_unavailable"
    case planFileInvalid = "use_plan_file_invalid"
    case planTransportChanged = "use_plan_transport_changed"
    case planFieldsInvalid = "use_plan_fields_invalid"
    case planIdentityInvalid = "use_plan_identity_invalid"
    case planExpired = "use_plan_expired"
    case artifactMismatch = "use_artifact_mismatch"
    case documentMismatch = "use_document_mismatch"
    case appIdentityMismatch = "use_app_identity_mismatch"
    case runtimeBuildMismatch = "use_runtime_build_mismatch"
    case acceptanceMismatch = "use_acceptance_mismatch"
    case scenarioMissing = "use_scenario_missing"
    case scenarioMismatch = "use_scenario_mismatch"
    case actionContractMismatch = "use_action_contract_mismatch"
    case observationContractMismatch = "use_observation_contract_mismatch"
    case actionUnsupported = "use_action_unsupported"
    case observationUnsupported = "use_observation_unsupported"
    case visibleActionMissing = "use_visible_action_missing"
    case controlMissing = "use_control_missing"
    case controlNotVisible = "use_control_not_visible"
    case actionFailed = "use_action_failed"
    case observationFailed = "use_observation_failed"
    case fixtureMissing = "use_fixture_missing"
    case fixtureInvalid = "use_fixture_invalid"
    case fixtureMismatch = "use_fixture_mismatch"
    case persistenceFailed = "use_persistence_failed"
    case networkRequest = "use_network_request"
    case webViewMissing = "use_web_view_missing"
    case proofPathInvalid = "use_proof_path_invalid"
    case proofParentInvalid = "use_proof_parent_invalid"
    case proofAlreadyExists = "use_proof_already_exists"
    case proofWriteFailed = "use_proof_write_failed"

    var errorDescription: String? { rawValue }
}

struct LocalMaxxingRuntimeUseStep {
    let id: String
    let kind: String
    let arguments: [String: Any]
}

struct LocalMaxxingRuntimeUseFixture: Equatable, Sendable {
    static let maximumBytes = 16 * 1024 * 1024

    let id: String
    let sha256: String
    let mediaType: String
    let sizeBytes: Int
}

struct LocalMaxxingRuntimeUseFixturePayload: Equatable, Sendable {
    let contract: LocalMaxxingRuntimeUseFixture
    let data: Data
}

struct LocalMaxxingRuntimeUsePhasePlan {
    let phase: LocalMaxxingRuntimeUsePhase
    let scenarioID: String
    let scenarioSHA256: String
    let initialData: [String: Any]
    let actions: [LocalMaxxingRuntimeUseStep]
    let observations: [LocalMaxxingRuntimeUseStep]
    let actionContractSHA256: String
    let observationContractSHA256: String
    let persistenceExpected: String
    let fixtures: [String: LocalMaxxingRuntimeUseFixture]
}

struct LocalMaxxingRuntimeUsePlan {
    static let maximumBytes = 1024 * 1024

    let artifactSHA256: String
    let scanSHA256: String
    let appID: String
    let appIdentitySHA256: String
    let runtimeBuildSHA256: String
    let acceptanceSHA256: String
    let persistenceExpectation: String
    let issuedAtMS: Int64
    let expiresAtMS: Int64
    let phases: [LocalMaxxingRuntimeUsePhase: LocalMaxxingRuntimeUsePhasePlan]
    let planSHA256: String
    var consumerTrace: [[String: String]] = []
    var continuesRecords: Bool = false

    static func load(
        request: LocalMaxxingRuntimeUseRequest,
        activation: LocalMaxxingRuntimeActivation,
        runtimeBuildSHA256: String,
        nowMS: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) throws -> LocalMaxxingRuntimeUsePlan {
        let bytes = try readRegularFile(request.planPath)
        guard Self.sha256(bytes) == request.planTransportSHA256 else {
            throw LocalMaxxingRuntimeUseError.planTransportChanged
        }
        let raw: Any
        do {
            raw = try JSONSerialization.jsonObject(with: bytes)
        } catch {
            throw LocalMaxxingRuntimeUseError.planFileInvalid
        }
        let top = try object(raw)
        var planKeys: Set<String> = [
            "schema_version", "kind", "artifact_sha256", "scan_sha256",
            "app_id", "app_identity_sha256", "runtime_build_sha256",
            "acceptance_sha256", "persistence_expectation", "issued_at_ms",
            "expires_at_ms", "phases", "authority", "synthetic",
            "test_only", "plan_sha256",
        ]
        if top["consumer_trace"] != nil { planKeys.insert("consumer_trace") }
        if top["record_continuation"] != nil { planKeys.insert("record_continuation") }
        try exactKeys(top, planKeys)
        guard try integer(top, "schema_version") == 1,
              try string(top, "kind") == "localmaxxing_application_use_plan",
              try string(top, "authority") == "atlas_controller",
              try boolean(top, "synthetic") == false,
              try boolean(top, "test_only") == false else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let artifactSHA256 = try digest(top, "artifact_sha256")
        let scanSHA256 = try digest(top, "scan_sha256")
        let appID = try nonempty(top, "app_id")
        let appIdentitySHA256 = try digest(top, "app_identity_sha256")
        let expectedRuntimeBuildSHA256 = try digest(top, "runtime_build_sha256")
        let acceptanceSHA256 = try digest(top, "acceptance_sha256")
        let persistenceExpectation = try string(top, "persistence_expectation")
        guard ["not_applicable", "preserve", "reset"]
                .contains(persistenceExpectation) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let issuedAtMS = try integer(top, "issued_at_ms")
        let expiresAtMS = try integer(top, "expires_at_ms")
        let planSHA256 = try digest(top, "plan_sha256")
        guard issuedAtMS > 0, expiresAtMS >= issuedAtMS,
              nowMS >= issuedAtMS, nowMS <= expiresAtMS else {
            throw LocalMaxxingRuntimeUseError.planExpired
        }
        guard artifactSHA256 == activation.artifactSHA256 else {
            throw LocalMaxxingRuntimeUseError.artifactMismatch
        }
        guard appID == activation.appID else {
            throw LocalMaxxingRuntimeUseError.appIdentityMismatch
        }
        guard expectedRuntimeBuildSHA256 == runtimeBuildSHA256 else {
            throw LocalMaxxingRuntimeUseError.runtimeBuildMismatch
        }
        var unsigned = top
        unsigned.removeValue(forKey: "plan_sha256")
        guard Self.sha256(Data(try canonicalJSON(unsigned).utf8))
                == planSHA256 else {
            throw LocalMaxxingRuntimeUseError.planIdentityInvalid
        }
        guard let phaseItems = top["phases"] as? [Any], phaseItems.count == 2 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        var phases: [LocalMaxxingRuntimeUsePhase: LocalMaxxingRuntimeUsePhasePlan] = [:]
        for rawPhase in phaseItems {
            let parsed = try parsePhase(rawPhase)
            guard phases[parsed.phase] == nil else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
            phases[parsed.phase] = parsed
        }
        guard phases.count == 2,
              phases[.first] != nil, phases[.reopen] != nil else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let continuesRecords = try parseRecordContinuation(top["record_continuation"])
        if continuesRecords {
            let marker = try object(top["record_continuation"]!)
            let staticContinuation = try string(marker, "mode") == "retired_static_record_snapshot"
            guard (staticContinuation ? activation.isStaticRecords : activation.isPythonHandler), persistenceExpectation == "preserve",
                  phases.values.allSatisfy({ $0.initialData.isEmpty && $0.fixtures.isEmpty }) else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        guard phases[.first]?.persistenceExpected == "not_applicable",
              phases[.reopen]?.persistenceExpected == persistenceExpectation else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        guard let selected = phases[request.phase],
              activation.acceptanceWorkflows.contains(selected.scenarioID) else {
            throw LocalMaxxingRuntimeUseError.scenarioMissing
        }
        guard Set(request.fixturePaths.keys) == Set(selected.fixtures.keys),
              request.fixturePaths.values.allSatisfy({ path in
                  isCanonicalAbsolutePath(path)
              }) else {
            throw LocalMaxxingRuntimeUseError.fixtureMissing
        }
        let selectedHasVisibleAction = selected.actions.contains(where: {
            $0.arguments["selector"] is String
        })
        // Reopening to inspect a saved value is meaningful UI verification.
        // Require a real first-use action, then permit bound DOM observations
        // without manufacturing another mutation just to satisfy admission.
        let observesReopenedUI = request.phase == .reopen
            && phases[.first]!.actions.contains(where: { $0.arguments["selector"] is String })
            && selected.observations.contains(where: { $0.arguments["selector"] is String })
        let observesVisibleUI = selected.observations.contains(where: {
            $0.arguments["selector"] is String
        })
        // A bound visibility/value assertion is a valid read-only UI check.
        // It does not manufacture evidence of mutation or persistence.
        guard selectedHasVisibleAction || observesReopenedUI || observesVisibleUI else {
            throw LocalMaxxingRuntimeUseError.visibleActionMissing
        }
        return LocalMaxxingRuntimeUsePlan(
            artifactSHA256: artifactSHA256,
            scanSHA256: scanSHA256,
            appID: appID,
            appIdentitySHA256: appIdentitySHA256,
            runtimeBuildSHA256: expectedRuntimeBuildSHA256,
            acceptanceSHA256: acceptanceSHA256,
            persistenceExpectation: persistenceExpectation,
            issuedAtMS: issuedAtMS,
            expiresAtMS: expiresAtMS,
            phases: phases,
            planSHA256: planSHA256,
            consumerTrace: try parseConsumerTrace(top["consumer_trace"]),
            continuesRecords: continuesRecords
        )
    }

    static func parseRecordContinuation(_ value: Any?) throws -> Bool {
        guard let value else { return false }
        let row = try object(value)
        let hashes = ["source_artifact_sha256", "source_plan_sha256", "source_use_record_sha256",
                      "storage_root_sha256", "record_schema_sha256", "snapshot_sha256"]
        try exactKeys(row, Set(hashes).union(["version", "mode", "effective_app_identity"]))
        let mode = try string(row, "mode")
        let identityPattern = mode == "retired_static_record_snapshot" ? "^static-app-[0-9a-f]{64}$" : "^runtime-app-[0-9a-f]{64}$"
        guard try integer(row, "version") == 1,
              ["retired_record_snapshot", "retired_static_record_snapshot"].contains(mode),
              try string(row, "effective_app_identity").range(
                of: identityPattern, options: .regularExpression) != nil else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        for key in hashes { _ = try digest(row, key) }
        return true
    }

    private static func parseConsumerTrace(_ value: Any?) throws -> [[String: String]] {
        guard let value else { return [] }
        guard let rows = value as? [[String: String]], rows.count <= 8,
              try JSONSerialization.data(withJSONObject: rows).count <= 65536 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let fields: Set<String> = ["id", "attempt_id", "candidate_sha256", "contract_sha256", "requirement_id",
                                  "producer_symbol", "producer_source", "consumer_symbol", "consumer_source"]
        var ids = Set<String>()
        for row in rows {
            let members: Set<String> = ["producer_member_sha256", "consumer_member_sha256"]
            let kernel = ["kernel-business-v1", "kernel-business-v2"].contains(row["profile"] ?? "")
            let component = row["profile"] == "feature-components-v1"
            let feature = row["profile"] == "feature-actions-v1" || component
            let componentFields: Set<String> = component ? ["component_kind", "component_contract_sha256", "action_symbol", "action_source", "action_member_sha256", "action_attempt_id"] : []
            guard (feature ? Set(row.keys) == fields.union(members).union(["profile", "feature_id"]).union(componentFields) : kernel ? Set(row.keys) == fields.union(members).union(["profile"]) :
                (Set(row.keys) == fields || Set(row.keys) == fields.union(members))), let id = row["id"], ids.insert(id).inserted else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
            var unsigned = row; unsigned.removeValue(forKey: "id")
            guard sha256(Data(try canonicalJSON(unsigned).utf8)) == id else {
                throw LocalMaxxingRuntimeUseError.planIdentityInvalid
            }
            if kernel {
                guard row["producer_source"]!.hasPrefix("def " + row["producer_symbol"]! + "("),
                      row["consumer_symbol"] == "handle_workflow",
                      row["consumer_source"] == "trusted-workflow-kernel-v" + (row["profile"] == "kernel-business-v2" ? "2" : "1") + ":" + row["consumer_member_sha256"]! else {
                    throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                }
                continue
            }
            if feature {
                guard rows.allSatisfy({ $0["profile"] == row["profile"] }),
                      row["consumer_symbol"] == "invokeFeatureAction",
                      row["feature_id"]!.range(of: "^[A-Za-z0-9_-]{1,96}$", options: .regularExpression) != nil else {
                    throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                }
            }
            if component {
                guard ["action", "helper"].contains(row["component_kind"]!),
                      row["component_contract_sha256"]!.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                      row["action_member_sha256"]!.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                      row["action_symbol"]!.range(of: "^[A-Za-z_$][A-Za-z0-9_$]{0,95}$", options: .regularExpression) != nil,
                      row["action_source"]!.hasPrefix("async function " + row["action_symbol"]! + "("),
                      row["action_source"]!.hasSuffix("}"), row["action_source"]!.utf8.count <= 16000 else {
                    throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                }
                if row["component_kind"] == "action" {
                    guard row["action_source"] == row["producer_source"], row["action_symbol"] == row["producer_symbol"],
                          row["action_member_sha256"] == row["producer_member_sha256"], row["action_attempt_id"] == row["attempt_id"] else {
                        throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                    }
                }
                if row["component_kind"] == "helper" && row["producer_source"]!.hasPrefix("async ") {
                    throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                }
            }
            for prefix in ["producer", "consumer"] {
                let symbol = row[prefix + "_symbol"]!, source = row[prefix + "_source"]!
                guard symbol.range(of: "^[A-Za-z_$][A-Za-z0-9_$]{0,95}$", options: .regularExpression) != nil,
                      (source.hasPrefix("function " + symbol + "(") ||
                       ((prefix == "producer" || feature) && source.hasPrefix("async function " + symbol + "("))), source.hasSuffix("}"),
                      source.utf8.count <= 16000 else { throw LocalMaxxingRuntimeUseError.planFieldsInvalid }
            }
        }
        return rows
    }

    private static func parsePhase(_ raw: Any) throws -> LocalMaxxingRuntimeUsePhasePlan {
        let value = try object(raw)
        try exactKeys(value, [
            "schema_version", "phase", "scenario_id", "scenario_sha256",
            "initial_data", "actions", "observations", "action_contract_sha256",
            "observation_contract_sha256", "persistence_expected", "fixtures",
        ])
        guard try integer(value, "schema_version") == 1,
              let phase = LocalMaxxingRuntimeUsePhase(
                rawValue: try string(value, "phase")
              ) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        guard let rawActions = value["actions"] as? [Any],
              let rawObservations = value["observations"] as? [Any],
              !rawActions.isEmpty, !rawObservations.isEmpty,
              rawActions.count <= 256, rawObservations.count <= 256 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let actionContract = try digest(value, "action_contract_sha256")
        let observationContract = try digest(value, "observation_contract_sha256")
        guard let rawInitialData = value["initial_data"] else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let initialData = try object(rawInitialData)
        guard Data(try canonicalJSON(initialData).utf8).count <= 48 * 1024 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        guard sha256(Data(try canonicalJSON(rawActions).utf8)) == actionContract else {
            throw LocalMaxxingRuntimeUseError.actionContractMismatch
        }
        guard sha256(Data(try canonicalJSON(rawObservations).utf8))
                == observationContract else {
            throw LocalMaxxingRuntimeUseError.observationContractMismatch
        }
        let actions = try rawActions.map { try parseStep($0, observation: false) }
        let observations = try rawObservations.map {
            try parseStep($0, observation: true)
        }
        let identifiers = actions.map(\.id) + observations.map(\.id)
        guard identifiers.count == Set(identifiers).count else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let persistence = try string(value, "persistence_expected")
        guard ["not_applicable", "preserve", "reset"].contains(persistence) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        guard let rawFixtures = value["fixtures"] as? [Any],
              rawFixtures.count <= 64 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let fixtures = try rawFixtures.map(parseFixture)
        guard fixtures.map(\.id).count == Set(fixtures.map(\.id)).count else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let byFixtureID = Dictionary(uniqueKeysWithValues: fixtures.map {
            ($0.id, $0)
        })
        guard fixtures.reduce(0, { $0 + $1.sizeBytes }) <= 32 * 1024 * 1024 else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        let referencedFixtureIDs = Set(actions.compactMap {
            $0.arguments["fixture_id"] as? String
        })
        guard referencedFixtureIDs == Set(byFixtureID.keys) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return LocalMaxxingRuntimeUsePhasePlan(
            phase: phase,
            scenarioID: try identifier(value, "scenario_id"),
            scenarioSHA256: try digest(value, "scenario_sha256"),
            initialData: initialData,
            actions: actions,
            observations: observations,
            actionContractSHA256: actionContract,
            observationContractSHA256: observationContract,
            persistenceExpected: persistence,
            fixtures: byFixtureID
        )
    }

    private static func parseFixture(_ raw: Any) throws -> LocalMaxxingRuntimeUseFixture {
        let value = try object(raw)
        try exactKeys(value, ["id", "sha256", "media_type", "size_bytes"])
        let id = try identifier(value, "id")
        let sha256 = try digest(value, "sha256")
        let mediaType = try string(value, "media_type")
        guard mediaType.range(
            of: #"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$"#,
            options: .regularExpression
        ) != nil,
              let rawSize = integerValue(value["size_bytes"]),
              0...Int64(LocalMaxxingRuntimeUseFixture.maximumBytes) ~= rawSize else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return LocalMaxxingRuntimeUseFixture(
            id: id,
            sha256: sha256,
            mediaType: mediaType,
            sizeBytes: Int(rawSize)
        )
    }

    private static func parseStep(
        _ raw: Any,
        observation: Bool
    ) throws -> LocalMaxxingRuntimeUseStep {
        let value = try object(raw)
        try exactKeys(value, ["id", "kind", "arguments"])
        let id = try identifier(value, "id")
        let kind = try identifier(value, "kind")
        guard let arguments = value["arguments"] as? [String: Any] else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        try validateArguments(arguments, kind: kind, observation: observation)
        return LocalMaxxingRuntimeUseStep(id: id, kind: kind, arguments: arguments)
    }

    private static func validateArguments(
        _ value: [String: Any],
        kind: String,
        observation: Bool
    ) throws {
        let contracts: [String: (Set<String>, Set<String>)] = observation ? [
            "assert_visible": (["selector", "expected"], ["selector", "expected"]),
            "assert_text": (["selector", "expected"], ["selector", "expected"]),
            "assert_value": (["selector", "expected"], ["selector", "expected"]),
            "assert_checked": (["selector", "expected"], ["selector", "expected"]),
            "assert_table": (["selector", "expected"], ["selector", "expected"]),
            "assert_numeric": (
                ["selector", "expected", "tolerance", "rounding"],
                ["selector", "expected", "tolerance"]
            ),
            "assert_chart_data": (["selector", "expected"], ["selector", "expected"]),
            "assert_attribute": (
                ["selector", "attribute", "expected"],
                ["selector", "attribute", "expected"]
            ),
            "assert_accessible": (["selector", "expected"], ["selector", "expected"]),
            "assert_download": (["expected"], ["expected"]),
            "assert_clipboard": (["expected"], ["expected"]),
            "assert_layout": (["expected"], ["expected"]),
            "assert_storage": (["expected"], ["expected"]),
            "assert_persistence": (["expected"], ["expected"]),
            "assert_no_external_network": (["expected"], ["expected"]),
            "assert_no_orphan_helper": (["expected"], ["expected"]),
        ] : [
            "assert_storage": (["expected"], ["expected"]),
            "assert_visible": (["selector", "expected"], ["selector", "expected"]),
            "assert_text": (["selector", "expected"], ["selector", "expected"]),
            "assert_value": (["selector", "expected"], ["selector", "expected"]),
            "assert_checked": (["selector", "expected"], ["selector", "expected"]),
            "open": ([], []),
            "assert_download": (["expected"], ["expected"]),
            "assert_clipboard": (["expected"], ["expected"]),
            "assert_layout": (["expected"], ["expected"]),
            "fill": (["selector", "value"], ["selector", "value"]),
            "click": (["selector"], ["selector"]),
            "scroll": (["selector"], ["selector"]),
            "select": (["selector", "value"], ["selector", "value"]),
            "set_checked": (["selector", "checked"], ["selector", "checked"]),
            "press_key": (["selector", "key"], ["key"]),
            "import_fixture": (["selector", "fixture_id"], ["fixture_id"]),
            "export": (["selector"], ["selector"]),
            "export_approve": ([], []),
            "clipboard_approve": ([], []),
            "reload": ([], []),
            "relaunch": ([], []),
            "close": ([], []),
            "reopen": ([], []),
            "resize": (["width", "height"], ["width", "height"]),
        ]
        guard let contract = contracts[kind] else {
            throw observation
                ? LocalMaxxingRuntimeUseError.observationUnsupported
                : LocalMaxxingRuntimeUseError.actionUnsupported
        }
        guard Set(value.keys).isSubset(of: contract.0),
              contract.1.isSubset(of: Set(value.keys)) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        if let selector = value["selector"] {
            guard let text = selector as? String, stableSelector(text) else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        if kind == "fill" || kind == "select" {
            guard value["value"] is String else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        if kind == "set_checked" || kind == "assert_visible"
            || kind == "assert_checked" || kind == "assert_no_external_network"
            || kind == "assert_no_orphan_helper" {
            guard isBoolean(value[kind == "set_checked" ? "checked" : "expected"])
            else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        if kind == "press_key" {
            guard let key = value["key"] as? String, !key.isEmpty, key.count <= 64 else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        if kind == "resize" {
            for field in ["width", "height"] {
                guard let size = integerValue(value[field]), 1...16_384 ~= size else {
                    throw LocalMaxxingRuntimeUseError.planFieldsInvalid
                }
            }
        }
        if kind == "assert_numeric" {
            guard numberValue(value["expected"]) != nil,
                  let tolerance = numberValue(value["tolerance"]), tolerance >= 0 else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
        }
        if kind == "assert_download" {
            guard let expected = value["expected"] as? [String: Any], Set(expected.keys) == ["filename", "text"],
                  let filename = expected["filename"] as? String, LocalMaxxingRuntimeExport.validFilename(filename),
                  let text = expected["text"] as? String, text.utf8.count <= LocalMaxxingRuntimeExport.maximumBytes,
                  !text.contains("\0") else { throw LocalMaxxingRuntimeUseError.planFieldsInvalid }
        }
        if kind == "assert_clipboard" {
            guard let text = value["expected"] as? String, text.utf8.count <= LocalMaxxingRuntimeClipboard.maximumBytes,
                  !text.contains("\0") else { throw LocalMaxxingRuntimeUseError.planFieldsInvalid }
        }
        if kind == "assert_layout" && !LocalMaxxingRuntimeLayout.validExpected(value["expected"]) {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
    }

    private static func readRegularFile(_ path: String) throws -> Data {
        guard isCanonicalAbsolutePath(path) else {
            throw LocalMaxxingRuntimeUseError.planFileInvalid
        }
        let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW)
        guard descriptor >= 0 else {
            throw LocalMaxxingRuntimeUseError.planUnavailable
        }
        defer { Darwin.close(descriptor) }
        var before = stat()
        guard Darwin.fstat(descriptor, &before) == 0,
              (before.st_mode & S_IFMT) == S_IFREG,
              before.st_size > 1,
              before.st_size <= maximumBytes else {
            throw LocalMaxxingRuntimeUseError.planFileInvalid
        }
        var data = Data(count: Int(before.st_size))
        let readAll = data.withUnsafeMutableBytes { buffer -> Bool in
            guard let base = buffer.baseAddress else { return false }
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.read(
                    descriptor,
                    base.advanced(by: offset),
                    buffer.count - offset
                )
                if count <= 0 { return false }
                offset += count
            }
            return true
        }
        var after = stat()
        guard readAll, Darwin.fstat(descriptor, &after) == 0,
              before.st_dev == after.st_dev, before.st_ino == after.st_ino,
              before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else {
            throw LocalMaxxingRuntimeUseError.planFileInvalid
        }
        return data
    }

    static func isCanonicalAbsolutePath(_ path: String) -> Bool {
        let components = path.split(
            separator: "/",
            omittingEmptySubsequences: false
        )
        return path.hasPrefix("/")
            && !path.contains("\0")
            && components.first?.isEmpty == true
            && components.count > 1
            && components.dropFirst().allSatisfy {
                !$0.isEmpty && $0 != "." && $0 != ".."
            }
    }

    static func canonicalExistingPath(_ path: String) -> String? {
        guard isCanonicalAbsolutePath(path) else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        return buffer.withUnsafeMutableBufferPointer { destination in
            path.withCString { source in
                guard let base = destination.baseAddress,
                      Darwin.realpath(source, base) != nil else {
                    return nil
                }
                return String(cString: base)
            }
        }
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func canonicalJSON(_ value: Any) throws -> String {
        if value is NSNull { return "null" }
        if let string = value as? String { return quotedJSON(string) }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                return number.boolValue ? "true" : "false"
            }
            let type = String(cString: number.objCType)
            if "cislqCISLQ".contains(type) {
                return number.stringValue
            }
            let result = String(number.doubleValue)
            guard result != "nan", result != "inf", result != "-inf" else {
                throw LocalMaxxingRuntimeUseError.planFieldsInvalid
            }
            return result
        }
        if let array = value as? [Any] {
            return "[" + (try array.map(canonicalJSON)).joined(separator: ",") + "]"
        }
        if let object = value as? [String: Any] {
            return "{" + (try object.keys.sorted().map { key in
                quotedJSON(key) + ":" + (try canonicalJSON(object[key] as Any))
            }).joined(separator: ",") + "}"
        }
        throw LocalMaxxingRuntimeUseError.planFieldsInvalid
    }

    static func observationValuesEqual(_ lhs: Any, _ rhs: Any) -> Bool {
        if lhs is NSNull || rhs is NSNull {
            return lhs is NSNull && rhs is NSNull
        }
        if let lhsNumber = lhs as? NSNumber,
           let rhsNumber = rhs as? NSNumber {
            let lhsIsBoolean = CFGetTypeID(lhsNumber) == CFBooleanGetTypeID()
            let rhsIsBoolean = CFGetTypeID(rhsNumber) == CFBooleanGetTypeID()
            guard lhsIsBoolean == rhsIsBoolean else { return false }
            return lhsIsBoolean
                ? lhsNumber.boolValue == rhsNumber.boolValue
                : lhsNumber.doubleValue == rhsNumber.doubleValue
        }
        if let lhsString = lhs as? String,
           let rhsString = rhs as? String {
            return lhsString == rhsString
        }
        if let lhsArray = lhs as? [Any],
           let rhsArray = rhs as? [Any] {
            return lhsArray.count == rhsArray.count
                && zip(lhsArray, rhsArray).allSatisfy(observationValuesEqual)
        }
        if let lhsObject = lhs as? [String: Any],
           let rhsObject = rhs as? [String: Any] {
            return lhsObject.keys == rhsObject.keys
                && lhsObject.allSatisfy { key, value in
                    guard let rhsValue = rhsObject[key] else { return false }
                    return observationValuesEqual(value, rhsValue)
                }
        }
        return false
    }

    private static func quotedJSON(_ value: String) -> String {
        var result = "\""
        for unit in value.utf16 {
            switch unit {
            case 0x22: result += "\\\""
            case 0x5c: result += "\\\\"
            case 0x08: result += "\\b"
            case 0x0c: result += "\\f"
            case 0x0a: result += "\\n"
            case 0x0d: result += "\\r"
            case 0x09: result += "\\t"
            case 0x20...0x7e:
                result.unicodeScalars.append(UnicodeScalar(unit)!)
            default:
                result += String(format: "\\u%04x", unit)
            }
        }
        return result + "\""
    }

    private static func object(_ value: Any) throws -> [String: Any] {
        guard let result = value as? [String: Any] else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func exactKeys(_ value: [String: Any], _ keys: Set<String>) throws {
        guard Set(value.keys) == keys else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
    }

    private static func string(_ value: [String: Any], _ key: String) throws -> String {
        guard let result = value[key] as? String else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func nonempty(_ value: [String: Any], _ key: String) throws -> String {
        let result = try string(value, key)
        guard !result.isEmpty, result.count <= 256, !result.contains("\0") else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func identifier(_ value: [String: Any], _ key: String) throws -> String {
        let result = try nonempty(value, key)
        guard result.range(
            of: #"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$"#,
            options: .regularExpression
        ) != nil else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func digest(_ value: [String: Any], _ key: String) throws -> String {
        let result = try string(value, key)
        guard LocalMaxxingRuntimeActivation.isSHA256(result) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func integer(_ value: [String: Any], _ key: String) throws -> Int64 {
        guard let result = integerValue(value[key]) else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return result
    }

    private static func boolean(_ value: [String: Any], _ key: String) throws -> Bool {
        guard let result = value[key], isBoolean(result),
              let number = result as? NSNumber else {
            throw LocalMaxxingRuntimeUseError.planFieldsInvalid
        }
        return number.boolValue
    }

    private static func integerValue(_ value: Any?) -> Int64? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let type = String(cString: number.objCType)
        guard "cislqCISLQ".contains(type) else { return nil }
        return number.int64Value
    }

    private static func numberValue(_ value: Any?) -> Double? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue.isFinite else { return nil }
        return number.doubleValue
    }

    private static func isBoolean(_ value: Any?) -> Bool {
        guard let value else { return false }
        return CFGetTypeID(value as CFTypeRef) == CFBooleanGetTypeID()
    }

    private static func stableSelector(_ value: String) -> Bool {
        value.range(
            of: #"^#[A-Za-z][A-Za-z0-9_.:-]*$"#,
            options: .regularExpression
        ) != nil || value.range(
            of: #"^\[data-omx(?:-[a-z0-9-]+)?=\"[A-Za-z0-9_.:-]+\"\]$"#,
            options: .regularExpression
        ) != nil
    }
}

struct LocalMaxxingRuntimeUseObservationEvidence: Codable, Equatable, Sendable {
    let observationID: String
    let kind: String
    let actualSHA256: String
    let matched: Bool
    let observedAtMS: Int64

    enum CodingKeys: String, CodingKey {
        case observationID = "observation_id"
        case kind
        case actualSHA256 = "actual_sha256"
        case matched
        case observedAtMS = "observed_at_ms"
    }
}

struct LocalMaxxingRuntimeUseActionEvidence: Codable, Equatable, Sendable {
    let actionID: String
    let kind: String
    let completedAtMS: Int64
    var recordTransition: LocalMaxxingRuntimeRecordTransitionEvidence? = nil

    enum CodingKeys: String, CodingKey {
        case actionID = "action_id"
        case kind
        case completedAtMS = "completed_at_ms"
        case recordTransition = "record_transition"
    }
}

/// Host-read records after the awaited application work has settled. This is
/// evidence of a transition during a contracted UI action, not guest testimony.
struct LocalMaxxingRuntimeRecordTransitionEvidence: Codable, Equatable, Sendable {
    let version: Int
    let beforeRevision: Int
    let afterRevision: Int
    let beforeSnapshotSHA256: String
    let afterSnapshotSHA256: String
    let consumerExecution: String?

    enum CodingKeys: String, CodingKey {
        case version
        case beforeRevision = "before_revision"
        case afterRevision = "after_revision"
        case beforeSnapshotSHA256 = "before_snapshot_sha256"
        case afterSnapshotSHA256 = "after_snapshot_sha256"
        case consumerExecution = "consumer_execution"
    }
}

struct LocalMaxxingRuntimeControlDiagnostics: Codable, Equatable, Sendable {
    let selectorSHA256: String
    let rectangle: [Double]
    let viewport: [Double]
    let scroll: [Double]
    let disabled: Bool
    let occluderTag: String
    let selectorMatches: Int?
    let documentReady: Bool?
}

struct LocalMaxxingRuntimeLayoutDiagnostics: Codable, Equatable, Sendable {
    let viewport: [Double]
    let horizontalOverflow: Double
    let visibleControls: Int
    let occludedControlIndexes: [Int]
    let truncated: Bool
}

struct LocalMaxxingRuntimeUseEvidence: Codable, Equatable, Sendable {
    let schemaVersion: Int
    let kind: String
    let outcome: String
    let failureReason: String
    let phase: String
    let planSHA256: String
    let artifactSHA256: String
    let scanSHA256: String
    let documentPathSHA256: String
    let appID: String
    let appIdentitySHA256: String
    let runtimeBuildSHA256: String
    let acceptanceSHA256: String
    let scenarioID: String
    let scenarioSHA256: String
    let actionContractSHA256: String
    let observationContractSHA256: String
    let persistenceExpected: String
    let persistenceObserved: String
    let persistenceBeforeActionsSHA256: String
    let persistenceAfterActionsSHA256: String
    let persistenceChallengeSHA256: String
    let persistenceChallengeObserved: Bool
    let processID: String
    let hostPID: Int32
    let sessionID: String
    let actions: [LocalMaxxingRuntimeUseActionEvidence]
    let observations: [LocalMaxxingRuntimeUseObservationEvidence]
    let networkViolationCount: Int
    let studioStarted: Bool
    let studioWindowVisible: Bool
    let generatedWindowCount: Int
    let generatedChildCount: Int
    let openedAtMS: Int64
    let usedAtMS: Int64
    let closedAtMS: Int64
    let controllerOwned: Bool
    let synthetic: Bool
    let testOnly: Bool
    var controlDiagnostics: LocalMaxxingRuntimeControlDiagnostics? = nil
    var layoutDiagnostics: LocalMaxxingRuntimeLayoutDiagnostics? = nil
    var consumerExecution: String? = nil

    enum CodingKeys: String, CodingKey {
        case consumerExecution = "consumer_execution"
        case schemaVersion = "schema_version"
        case kind, outcome
        case failureReason = "failure_reason"
        case phase
        case planSHA256 = "plan_sha256"
        case artifactSHA256 = "artifact_sha256"
        case scanSHA256 = "scan_sha256"
        case documentPathSHA256 = "document_path_sha256"
        case appID = "app_id"
        case appIdentitySHA256 = "app_identity_sha256"
        case runtimeBuildSHA256 = "runtime_build_sha256"
        case acceptanceSHA256 = "acceptance_sha256"
        case scenarioID = "scenario_id"
        case scenarioSHA256 = "scenario_sha256"
        case actionContractSHA256 = "action_contract_sha256"
        case observationContractSHA256 = "observation_contract_sha256"
        case persistenceExpected = "persistence_expected"
        case persistenceObserved = "persistence_observed"
        case persistenceBeforeActionsSHA256 = "persistence_before_actions_sha256"
        case persistenceAfterActionsSHA256 = "persistence_after_actions_sha256"
        case persistenceChallengeSHA256 = "persistence_challenge_sha256"
        case persistenceChallengeObserved = "persistence_challenge_observed"
        case processID = "process_id"
        case hostPID = "host_pid"
        case sessionID = "session_id"
        case actions
        case observations
        case networkViolationCount = "network_violation_count"
        case studioStarted = "studio_started"
        case studioWindowVisible = "studio_window_visible"
        case generatedWindowCount = "generated_window_count"
        case generatedChildCount = "generated_child_count"
        case openedAtMS = "opened_at_ms"
        case usedAtMS = "used_at_ms"
        case closedAtMS = "closed_at_ms"
        case controllerOwned = "controller_owned"
        case synthetic
        case testOnly = "test_only"
        case controlDiagnostics = "control_diagnostics"
        case layoutDiagnostics = "layout_diagnostics"
    }
}

struct LocalMaxxingRuntimePersistenceChallengeStore {
    private static let keyPrefix = "ai.localmaxxing.runtime.use."
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func write(namespace: String, challenge: String) -> Bool {
        let key = Self.keyPrefix + namespace
        defaults.set(challenge, forKey: key)
        _ = defaults.synchronize()
        return defaults.string(forKey: key) == challenge
    }

    func matches(namespace: String, challenge: String) -> Bool {
        defaults.string(forKey: Self.keyPrefix + namespace) == challenge
    }

    func remove(namespace: String) {
        defaults.removeObject(forKey: Self.keyPrefix + namespace)
        _ = defaults.synchronize()
    }
}

struct LocalMaxxingRuntimeUseFailureEvidence: Codable, Equatable, Sendable {
    let schemaVersion: Int
    let kind: String
    let outcome: String
    let failureReason: String
    let phase: String
    let planTransportSHA256: String
    let artifactSHA256: String
    let documentPathSHA256: String
    let hostPID: Int32
    let failedAtMS: Int64
    let controllerOwned: Bool
    let synthetic: Bool
    let testOnly: Bool

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case kind, outcome
        case failureReason = "failure_reason"
        case phase
        case planTransportSHA256 = "plan_transport_sha256"
        case artifactSHA256 = "artifact_sha256"
        case documentPathSHA256 = "document_path_sha256"
        case hostPID = "host_pid"
        case failedAtMS = "failed_at_ms"
        case controllerOwned = "controller_owned"
        case synthetic
        case testOnly = "test_only"
    }
}

enum LocalMaxxingRuntimeUseExecutor {
    static func sandboxProfileSHA256() throws -> String {
        let identity: [String: Any] = [
            // The app attests this closed profile before accepting documents.
            // Keep use-proof identity tied to that same profile (including
            // persisted folder grants), rather than a second outdated copy.
            "host_entitlements": LocalMaxxingRuntimeSandboxAttestation.required,
            "core_entitlements": [
                "com.apple.security.app-sandbox": true,
                "com.apple.security.inherit": true,
            ],
        ]
        return LocalMaxxingRuntimeUsePlan.sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(identity).utf8)
        )
    }

    static func runtimeBuildSHA256(
        bundleID: String? = Bundle.main.bundleIdentifier,
        shortVersion: String? = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleShortVersionString"
        ) as? String,
        bundleVersion: String? = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleVersion"
        ) as? String,
        executable: URL? = Bundle.main.executableURL
    ) throws -> String {
        guard bundleID == LocalMaxxingRuntimeIdentity.bundleIdentifier,
              let executable else {
            throw LocalMaxxingRuntimeUseError.runtimeBuildMismatch
        }
        let short = shortVersion?.trimmingCharacters(in: .whitespacesAndNewlines)
        let build = bundleVersion?.trimmingCharacters(in: .whitespacesAndNewlines)
        let selectedVersion = short?.isEmpty == false
            ? short
            : (build?.isEmpty == false ? build : nil)
        guard let selectedVersion else {
            throw LocalMaxxingRuntimeUseError.runtimeBuildMismatch
        }
        let handle: FileHandle
        do {
            handle = try FileHandle(forReadingFrom: executable)
        } catch {
            throw LocalMaxxingRuntimeUseError.runtimeBuildMismatch
        }
        defer { try? handle.close() }
        var hasher = SHA256()
        do {
            while let data = try handle.read(upToCount: 1024 * 1024), !data.isEmpty {
                hasher.update(data: data)
            }
        } catch {
            throw LocalMaxxingRuntimeUseError.runtimeBuildMismatch
        }
        let executableSHA256 = hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
        let identity: [String: Any] = [
            "host_bundle_id": LocalMaxxingRuntimeIdentity.bundleIdentifier,
            "host_bundle_version": selectedVersion,
            "host_executable_sha256": executableSHA256,
            "host_sandbox_sha256": try sandboxProfileSHA256(),
        ]
        return LocalMaxxingRuntimeUsePlan.sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(identity).utf8)
        )
    }

    @MainActor
    static func execute(
        request: LocalMaxxingRuntimeUseRequest,
        activation: LocalMaxxingRuntimeActivation,
        documentPath: String? = nil,
        webView: WKWebView,
        generatedWindowCount: Int,
        runtimeFailure: @escaping @MainActor () -> String? = { nil },
        networkAttemptCount: @escaping @MainActor () -> Int = { 0 },
        qualificationFixtureInstaller: (
            @MainActor (LocalMaxxingRuntimeUseFixturePayload) async throws -> Void
        )? = nil,
        runtimeStorageSnapshotProvider: (
            @MainActor () throws -> [String: Any]
        )? = nil,
        runtimeRecordSnapshotProvider: (
            @MainActor () throws -> [String: Any]
        )? = nil,
        qualificationInitialDataInstaller: (
            @MainActor ([String: Any]) throws -> Void
        )? = nil,
        applicationQuiescenceWaiter: (
            @MainActor () async throws -> Void
        )? = nil,
        runtimeManagedHelperProvider: (
            @MainActor () -> Bool
        )? = nil,
        workflowTraceProvider: (@MainActor ([[String: String]]) throws -> String)? = nil,
        runtimeBuildSHA256Provider: () throws -> String = {
            try LocalMaxxingRuntimeUseExecutor.runtimeBuildSHA256()
        }
    ) async throws -> LocalMaxxingRuntimeUseEvidence {
        let runtimeBuildSHA256 = try runtimeBuildSHA256Provider()
        let plan = try LocalMaxxingRuntimeUsePlan.load(
            request: request,
            activation: activation,
            runtimeBuildSHA256: runtimeBuildSHA256
        )
        guard let phase = plan.phases[request.phase] else {
            throw LocalMaxxingRuntimeUseError.scenarioMissing
        }
        let kernelTrace = !plan.consumerTrace.isEmpty && plan.consumerTrace.allSatisfy { ["kernel-business-v1", "kernel-business-v2"].contains($0["profile"] ?? "") }
        if kernelTrace && workflowTraceProvider == nil { throw LocalMaxxingRuntimeUseError.planFieldsInvalid }
        let consumerBefore = kernelTrace ? try workflowTraceProvider?(plan.consumerTrace) :
            try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: webView)
        let fixtures = try loadFixtures(
            contracts: phase.fixtures,
            paths: request.fixturePaths
        )
        let openedAtMS = timestampMS()
        let requestedDocumentPath = documentPath ?? activation.canonicalArtifactPath
        guard let observedDocumentPath = LocalMaxxingRuntimeUsePlan
                .canonicalExistingPath(requestedDocumentPath) else {
            throw LocalMaxxingRuntimeUseError.documentMismatch
        }
        let sessionID = UUID().uuidString.lowercased()
        let hostPID = ProcessInfo.processInfo.processIdentifier
        var actionEvidence: [LocalMaxxingRuntimeUseActionEvidence] = []
        var observationEvidence: [LocalMaxxingRuntimeUseObservationEvidence] = []
        var failureReason = ""
        var controlDiagnostics: LocalMaxxingRuntimeControlDiagnostics?
        var networkViolations = 0
        let emptyStorageSHA256 = try storageSnapshotSHA256([:])
        var persistenceBeforeActionsSHA256 = emptyStorageSHA256
        var persistenceAfterActionsSHA256 = emptyStorageSHA256
        let persistenceChallengeSHA256 = LocalMaxxingRuntimeUsePlan.sha256(
            Data(plan.planSHA256.utf8)
        )
        let durableChallengeStore = LocalMaxxingRuntimePersistenceChallengeStore()
        var persistenceChallengeObserved = false
        do {
            let before = try await storageSnapshot(webView)
            persistenceBeforeActionsSHA256 = try storageSnapshotSHA256(before)
            if request.phase == .reopen,
               phase.persistenceExpected != "not_applicable" {
                persistenceChallengeObserved = phase.persistenceExpected == "preserve"
                    ? durableChallengeStore.matches(
                        namespace: plan.appIdentitySHA256,
                        challenge: plan.planSHA256
                    )
                    : try await persistenceChallengeMatches(
                        webView,
                        challenge: plan.planSHA256
                    )
                if phase.persistenceExpected == "preserve",
                   !persistenceChallengeObserved {
                    throw LocalMaxxingRuntimeUseError.persistenceFailed
                }
                if phase.persistenceExpected == "reset",
                   persistenceChallengeObserved {
                    throw LocalMaxxingRuntimeUseError.persistenceFailed
                }
            }
            networkViolations = max(
                networkAttemptCount(),
                runtimeFailure() == nil ? 0 : 1
            )
            guard networkViolations == 0 else {
                throw LocalMaxxingRuntimeUseError.networkRequest
            }
            for action in phase.actions {
                try await applicationQuiescenceWaiter?()
                let recordsBefore = try runtimeRecordSnapshotProvider?()
                let actionConsumerBefore = recordsBefore == nil ? nil :
                    try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: webView)
                if action.kind.hasPrefix("assert_") {
                    let result: LocalMaxxingRuntimeUseObservationEvidence
                    if action.kind == "assert_storage",
                       let expected = action.arguments["expected"] as? [String: Any],
                       Set(expected.keys) == Set(["schema_version", "revision", "collections"]),
                       expected["schema_version"] is Int, expected["revision"] is Int,
                       expected["collections"] is [String: Any],
                       let runtimeRecordSnapshotProvider {
                        result = try await runtimeStorageObservationUntilMatched(
                            action, provider: runtimeRecordSnapshotProvider, attempts: 200
                        )
                    } else if action.kind == "assert_storage", let runtimeStorageSnapshotProvider {
                        result = try await runtimeStorageObservationUntilMatched(
                            action, provider: runtimeStorageSnapshotProvider, attempts: 200
                        )
                    } else {
                        result = try await observeUntilMatched(action, webView: webView, attempts: 200)
                    }
                    guard result.matched else {
                        throw LocalMaxxingRuntimeUseError.observationFailed
                    }
                } else {
                    try await performWhenReady(
                        action,
                        webView: webView,
                        fixtures: fixtures,
                        qualificationFixtureInstaller: qualificationFixtureInstaller,
                        attempts: 200
                    )
                }
                try await applicationQuiescenceWaiter?()
                var recordTransition: LocalMaxxingRuntimeRecordTransitionEvidence?
                if let recordsBefore, let recordsAfter = try runtimeRecordSnapshotProvider?() {
                    guard let beforeRevision = recordsBefore["revision"] as? Int,
                          let afterRevision = recordsAfter["revision"] as? Int,
                          beforeRevision >= 0, afterRevision >= beforeRevision else {
                        throw LocalMaxxingRuntimeUseError.persistenceFailed
                    }
                    recordTransition = LocalMaxxingRuntimeRecordTransitionEvidence(
                        version: 1, beforeRevision: beforeRevision, afterRevision: afterRevision,
                        beforeSnapshotSHA256: try storageSnapshotSHA256(recordsBefore),
                        afterSnapshotSHA256: try storageSnapshotSHA256(recordsAfter),
                        consumerExecution: try await LocalMaxxingRuntimeConsumerTrace.delta(
                            plan, from: webView, before: actionConsumerBefore)
                    )
                }
                actionEvidence.append(LocalMaxxingRuntimeUseActionEvidence(
                    actionID: action.id,
                    kind: action.kind,
                    completedAtMS: timestampMS(),
                    recordTransition: recordTransition
                ))
                networkViolations = max(
                    networkAttemptCount(),
                    runtimeFailure() == nil ? 0 : 1
                )
                if networkViolations != 0 {
                    throw LocalMaxxingRuntimeUseError.networkRequest
                }
            }
            for observation in phase.observations {
                let result: LocalMaxxingRuntimeUseObservationEvidence
                if observation.kind == "assert_no_external_network" {
                    networkViolations = max(
                        networkAttemptCount(),
                        try await networkViolationCount(webView)
                    )
                    result = try booleanObservation(
                        observation,
                        actual: networkViolations == 0
                    )
                } else if observation.kind == "assert_no_orphan_helper" {
                    // The active helper must be registered to this Runtime
                    // session; the outer lifecycle prover separately requires
                    // the Runtime process to terminate before reopening.
                    result = try booleanObservation(
                        observation,
                        actual: runtimeManagedHelperProvider?() == true
                    )
                } else if observation.kind == "assert_persistence",
                          let runtimeStorageSnapshotProvider {
                    result = try await runtimePersistenceObservationUntilMatched(
                        observation,
                        provider: runtimeStorageSnapshotProvider,
                        attempts: 200
                    )
                } else if observation.kind == "assert_storage",
                          let expected = observation.arguments["expected"] as? [String: Any],
                          Set(expected.keys) == Set(["schema_version", "revision", "collections"]),
                          expected["schema_version"] is Int, expected["revision"] is Int,
                          expected["collections"] is [String: Any],
                          let runtimeRecordSnapshotProvider {
                    result = try await runtimeStorageObservationUntilMatched(
                        observation,
                        provider: runtimeRecordSnapshotProvider,
                        attempts: 200
                    )
                } else if observation.kind == "assert_storage",
                          let runtimeStorageSnapshotProvider {
                    result = try await runtimeStorageObservationUntilMatched(
                        observation,
                        provider: runtimeStorageSnapshotProvider,
                        attempts: 200
                    )
                } else {
                    result = try await observeUntilMatched(
                        observation,
                        webView: webView,
                        attempts: 200
                    )
                }
                observationEvidence.append(result)
                guard result.matched else {
                    throw LocalMaxxingRuntimeUseError.observationFailed
                }
                networkViolations = max(
                    networkAttemptCount(),
                    runtimeFailure() == nil ? 0 : 1
                )
                if networkViolations != 0 {
                    throw LocalMaxxingRuntimeUseError.networkRequest
                }
            }
            if let handoffInitialData = reopenInitialDataHandoff(
                phase: request.phase,
                persistenceExpectation: plan.persistenceExpectation,
                firstInitialData: phase.initialData,
                reopenInitialData: plan.phases[.reopen]?.initialData ?? [:]
            ), let qualificationInitialDataInstaller {
                try qualificationInitialDataInstaller(handoffInitialData)
            }
            networkViolations = max(
                networkAttemptCount(),
                try await networkViolationCount(webView)
            )
            guard networkViolations == 0 else {
                throw LocalMaxxingRuntimeUseError.networkRequest
            }
            if request.phase == .first,
               plan.persistenceExpectation != "not_applicable" {
                persistenceChallengeObserved = plan.persistenceExpectation == "preserve"
                    ? durableChallengeStore.write(
                        namespace: plan.appIdentitySHA256,
                        challenge: plan.planSHA256
                    )
                    : try await writePersistenceChallenge(
                        webView,
                        challenge: plan.planSHA256
                    )
                guard persistenceChallengeObserved else {
                    throw LocalMaxxingRuntimeUseError.persistenceFailed
                }
            }
            let after = try await storageSnapshot(webView)
            persistenceAfterActionsSHA256 = try storageSnapshotSHA256(after)
        } catch {
            failureReason = actionFailureReason(error)
            if actionEvidence.count < phase.actions.count,
               let selector = phase.actions[actionEvidence.count].arguments["selector"] as? String {
                controlDiagnostics = try? await controlGeometry(webView, selector: selector)
            }
        }
        let layoutDiagnostics = try? await layoutGeometry(webView)
        let usedAtMS = max(openedAtMS, timestampMS())
        let persistenceObserved: String
        if failureReason.isEmpty, request.phase == .first {
            persistenceObserved = "not_applicable"
        } else if failureReason.isEmpty, phase.persistenceExpected == "preserve",
                  persistenceChallengeObserved {
            persistenceObserved = "preserve"
        } else if failureReason.isEmpty, phase.persistenceExpected == "reset",
                  !persistenceChallengeObserved {
            persistenceObserved = "reset"
        } else if failureReason.isEmpty,
                  phase.persistenceExpected == "not_applicable" {
            persistenceObserved = "not_applicable"
        } else {
            persistenceObserved = "not_observed"
        }
        if request.phase == .reopen,
           phase.persistenceExpected != "not_applicable" {
            if phase.persistenceExpected == "preserve" {
                durableChallengeStore.remove(namespace: plan.appIdentitySHA256)
            } else {
                try? await removePersistenceChallenge(
                    webView,
                    challenge: plan.planSHA256
                )
            }
        }
        let closedAtMS = max(usedAtMS, timestampMS())
        let consumerExecution: String?
        if kernelTrace {
            consumerExecution = try LocalMaxxingRuntimeConsumerTrace.deltaValues(before: consumerBefore,
                after: workflowTraceProvider?(plan.consumerTrace))
        } else {
            consumerExecution = try await LocalMaxxingRuntimeConsumerTrace.delta(plan, from: webView, before: consumerBefore)
        }
        return LocalMaxxingRuntimeUseEvidence(
            schemaVersion: 1,
            kind: "localmaxxing_runtime_use_phase",
            outcome: failureReason.isEmpty ? "passed" : "failed",
            failureReason: failureReason,
            phase: request.phase.rawValue,
            planSHA256: plan.planSHA256,
            artifactSHA256: plan.artifactSHA256,
            scanSHA256: plan.scanSHA256,
            documentPathSHA256: LocalMaxxingRuntimeUsePlan.sha256(
                Data(observedDocumentPath.utf8)
            ),
            appID: plan.appID,
            appIdentitySHA256: plan.appIdentitySHA256,
            runtimeBuildSHA256: plan.runtimeBuildSHA256,
            acceptanceSHA256: plan.acceptanceSHA256,
            scenarioID: phase.scenarioID,
            scenarioSHA256: phase.scenarioSHA256,
            actionContractSHA256: phase.actionContractSHA256,
            observationContractSHA256: phase.observationContractSHA256,
            persistenceExpected: phase.persistenceExpected,
            persistenceObserved: persistenceObserved,
            persistenceBeforeActionsSHA256: persistenceBeforeActionsSHA256,
            persistenceAfterActionsSHA256: persistenceAfterActionsSHA256,
            persistenceChallengeSHA256: persistenceChallengeSHA256,
            persistenceChallengeObserved: persistenceChallengeObserved,
            processID: "runtime-\(hostPID)-\(sessionID)",
            hostPID: hostPID,
            sessionID: sessionID,
            actions: actionEvidence,
            observations: observationEvidence,
            networkViolationCount: networkViolations,
            studioStarted: false,
            studioWindowVisible: false,
            generatedWindowCount: generatedWindowCount,
            generatedChildCount: 0,
            openedAtMS: openedAtMS,
            usedAtMS: usedAtMS,
            closedAtMS: closedAtMS,
            controllerOwned: true,
            synthetic: false,
            testOnly: false,
            controlDiagnostics: controlDiagnostics,
            layoutDiagnostics: layoutDiagnostics,
            consumerExecution: consumerExecution
        )
    }

    @MainActor
    private static func layoutGeometry(_ webView: WKWebView) async throws -> LocalMaxxingRuntimeLayoutDiagnostics? {
        // Bounded geometry diagnostics only. No values, labels, selectors or
        // records leave the page. Intentional overlays require scenario review.
        let script = #"""
        const controls=document.querySelectorAll('button,input:not([type=hidden]),select,textarea,a[href]');
        let visible=0; const occluded=[];
        for(let i=0;i<Math.min(controls.length,256);i++){
          const e=controls[i],r=e.getBoundingClientRect(),s=getComputedStyle(e);
          if(!r.width||!r.height||s.visibility==='hidden'||s.display==='none'||e.closest('[inert]'))continue;
          const x=r.x+r.width/2,y=r.y+r.height/2;
          if(x<0||y<0||x>=innerWidth||y>=innerHeight)continue;
          visible++;
          const hit=document.elementFromPoint(x,y);
          if(hit&&hit!==e&&!e.contains(hit)&&!hit.contains(e)&&!(hit.closest('label')?.control===e))occluded.push(i);
        }
        return {viewport:[innerWidth,innerHeight],horizontalOverflow:Math.max(0,document.documentElement.scrollWidth-document.documentElement.clientWidth),visibleControls:visible,occludedControlIndexes:occluded,truncated:controls.length>256};
        """#
        let raw = try await webView.callAsyncJavaScript(script, arguments: [:], in: nil,
            contentWorld: WKContentWorld.world(name: "ai.localmaxxing.runtime.use"))
        guard let value = raw as? [String: Any], let viewport = value["viewport"] as? [Double],
              viewport.count == 2, viewport.allSatisfy({ $0.isFinite }),
              let overflow = value["horizontalOverflow"] as? Double, overflow.isFinite,
              let visible = value["visibleControls"] as? Int,
              let occluded = value["occludedControlIndexes"] as? [Int],
              let truncated = value["truncated"] as? Bool else { return nil }
        return LocalMaxxingRuntimeLayoutDiagnostics(viewport: viewport, horizontalOverflow: overflow,
            visibleControls: visible, occludedControlIndexes: occluded, truncated: truncated)
    }

    @MainActor
    private static func controlGeometry(_ webView: WKWebView, selector: String) async throws -> LocalMaxxingRuntimeControlDiagnostics? {
        // Geometry only: never capture input values, text, HTML or private records.
        let script = #"""
        const matches=document.querySelectorAll(selector),e=matches[0];
        const r=e?e.getBoundingClientRect():{x:0,y:0,width:0,height:0};
        const hit=document.elementFromPoint(Math.max(0,Math.min(innerWidth-1,r.x+r.width/2)),Math.max(0,Math.min(innerHeight-1,r.y+r.height/2)));
        return {rectangle:[r.x,r.y,r.width,r.height],viewport:[innerWidth,innerHeight],scroll:[scrollX,scrollY],disabled:Boolean(e&&(e.disabled||e.readOnly||e.closest('[inert]'))),occluderTag:e&&hit&&hit!==e&&!e.contains(hit)?hit.tagName.slice(0,32):"",selectorMatches:matches.length,documentReady:document.readyState==="complete"};
        """#
        let raw = try await webView.callAsyncJavaScript(script, arguments: ["selector": selector], in: nil,
            contentWorld: WKContentWorld.world(name: "ai.localmaxxing.runtime.use"))
        guard let value = raw as? [String: Any], let rectangle = value["rectangle"] as? [Double],
              let viewport = value["viewport"] as? [Double], let scroll = value["scroll"] as? [Double],
              rectangle.count == 4, viewport.count == 2, scroll.count == 2,
              (rectangle + viewport + scroll).allSatisfy({ $0.isFinite }),
              let disabled = value["disabled"] as? Bool, let tag = value["occluderTag"] as? String,
              let matches = value["selectorMatches"] as? Int, matches >= 0,
              let ready = value["documentReady"] as? Bool else { return nil }
        return LocalMaxxingRuntimeControlDiagnostics(selectorSHA256: LocalMaxxingRuntimeUsePlan.sha256(Data(selector.utf8)),
            rectangle: rectangle, viewport: viewport, scroll: scroll, disabled: disabled, occluderTag: tag,
            selectorMatches: matches, documentReady: ready)
    }

    static func actionFailureReason(_ error: Error) -> String {
        if let useError = error as? LocalMaxxingRuntimeUseError {
            return useError.rawValue
        }
        if let pythonError = error as? LocalMaxxingRuntimePythonError {
            return pythonError.rawValue
        }
        if let helperError = error as? LocalMaxxingRuntimePythonHelperFailure {
            return helperError.code
        }
        return LocalMaxxingRuntimeUseError.actionFailed.rawValue
    }

    /// Keep the real NSError domain. Only a domain that cannot be stored as a
    /// short token becomes `unknown`. WKErrorDomain stays WKErrorDomain.
    static func recordedErrorDomain(_ domain: String) -> String {
        guard let first = domain.first, first.isLetter, domain.count <= 64 else {
            return "unknown"
        }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        if domain.unicodeScalars.contains(where: { !allowed.contains($0) }) {
            return "unknown"
        }
        return domain
    }

    static func write(
        _ evidence: LocalMaxxingRuntimeUseEvidence,
        request: LocalMaxxingRuntimeUseRequest
    ) throws {
        let url = try validatedProofURL(
            request: request,
            artifactSHA256: evidence.artifactSHA256
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data: Data
        do {
            data = try encoder.encode(evidence)
            data.append(0x0a)
            try LocalMaxxingRuntimeLaunchProbe.writeExclusive(data, to: url)
        } catch let error as LocalMaxxingRuntimeLaunchProbeError {
            switch error {
            case .proofAlreadyExists:
                throw LocalMaxxingRuntimeUseError.proofAlreadyExists
            default:
                throw LocalMaxxingRuntimeUseError.proofWriteFailed
            }
        } catch let error as LocalMaxxingRuntimeUseError {
            throw error
        } catch {
            throw LocalMaxxingRuntimeUseError.proofWriteFailed
        }
    }

    static func writeFailure(
        request: LocalMaxxingRuntimeUseRequest,
        documentPath: String,
        error: Error,
        stage: String = "unknown",
        processIdentifier: Int32 = ProcessInfo.processInfo.processIdentifier,
        nowMS: Int64 = timestampMS()
    ) throws -> LocalMaxxingRuntimeUseFailureEvidence {
        let proofName = URL(fileURLWithPath: request.proofPath).lastPathComponent
        let suffix = ".\(request.phase.rawValue).json"
        guard proofName.hasSuffix(suffix) else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        let artifactSHA256 = String(proofName.dropLast(suffix.count))
        guard LocalMaxxingRuntimeActivation.isSHA256(artifactSHA256) else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        guard let observedDocumentPath = LocalMaxxingRuntimeUsePlan
                .canonicalExistingPath(documentPath) else {
            throw LocalMaxxingRuntimeUseError.documentMismatch
        }
        let evidence = LocalMaxxingRuntimeUseFailureEvidence(
            schemaVersion: 1,
            kind: "localmaxxing_runtime_use_failure",
            outcome: "failed",
            failureReason: closedFailureReason(error),
            phase: request.phase.rawValue,
            planTransportSHA256: request.planTransportSHA256,
            artifactSHA256: artifactSHA256,
            documentPathSHA256: LocalMaxxingRuntimeUsePlan.sha256(
                Data(observedDocumentPath.utf8)
            ),
            hostPID: processIdentifier,
            failedAtMS: nowMS,
            controllerOwned: true,
            synthetic: false,
            testOnly: false
        )
        let url = try validatedProofURL(
            request: request,
            artifactSHA256: artifactSHA256
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data: Data
        do {
            data = try encoder.encode(evidence)
            data.append(0x0a)
            // Keep the v1 failure wire intact for retained controllers. The
            // bounded sidecar is published first and binds the exact receipt.
            let native = error as NSError
            let stages: Set<String> = ["document_staging", "activation_preparation",
                "plan_loading", "controller_installation", "navigation", "scenario_execution", "unknown"]
            var underlying: [[String: Any]] = []
            var cause = native.userInfo[NSUnderlyingErrorKey] as? NSError
            for _ in 0..<2 {
                guard let current = cause else { break }
                underlying.append(["domain": recordedErrorDomain(current.domain),
                                   "code": current.code])
                cause = current.userInfo[NSUnderlyingErrorKey] as? NSError
            }
            let diagnostic: [String: Any] = [
                "version": 1, "failure_receipt_sha256": LocalMaxxingRuntimeUsePlan.sha256(data),
                "stage": stages.contains(stage) ? stage : "unknown",
                "error_domain": recordedErrorDomain(native.domain),
                "error_code": native.code, "underlying": underlying
            ]
            let diagnosticData = try JSONSerialization.data(withJSONObject: diagnostic, options: [.sortedKeys])
            try LocalMaxxingRuntimeLaunchProbe.writeExclusive(diagnosticData,
                to: url.deletingPathExtension().appendingPathExtension("diagnostic.json"))
            try LocalMaxxingRuntimeLaunchProbe.writeExclusive(data, to: url)
        } catch let launchError as LocalMaxxingRuntimeLaunchProbeError {
            switch launchError {
            case .proofAlreadyExists:
                throw LocalMaxxingRuntimeUseError.proofAlreadyExists
            default:
                throw LocalMaxxingRuntimeUseError.proofWriteFailed
            }
        } catch let useError as LocalMaxxingRuntimeUseError {
            throw useError
        } catch {
            throw LocalMaxxingRuntimeUseError.proofWriteFailed
        }
        return evidence
    }

    static func closedFailureReason(_ error: Error) -> String {
        if let reservation = error as? LocalMaxxingRuntimeStorageReservationError {
            return reservation.rawValue
        }
        if let useError = error as? LocalMaxxingRuntimeUseError {
            return useError.rawValue
        }
        if let activationError = error as? LocalMaxxingRuntimeActivationError {
            switch activationError {
            case .invalidResponse:
                return "runtime_activation_invalid_response"
            case .responseTooLarge:
                return "runtime_activation_response_too_large"
            case .rejected, .preparationFailure:
                return "runtime_activation_rejected"
            case .commandFailed:
                return "runtime_activation_command_failed"
            case .timedOut:
                return "runtime_activation_timeout"
            case .policyMismatch:
                return "runtime_activation_policy_mismatch"
            }
        }
        if let pythonError = error as? LocalMaxxingRuntimePythonError {
            return pythonError.rawValue
        }
        if let helperError = error as? LocalMaxxingRuntimePythonHelperFailure {
            return helperError.code
        }
        if error is LocalMaxxingRuntimeDocumentError {
            return "runtime_document_stage_failed"
        }
        if let resource = error as? LocalMaxxingRuntimeResourceError {
            switch resource {
            case .invalidCache: return "runtime_resource_cache_invalid"
            case .invalidMarker: return "runtime_resource_marker_invalid"
            case .unsafePath: return "runtime_resource_path_unsafe"
            case .unavailable: return "runtime_resource_unavailable"
            case .digestMismatch: return "runtime_resource_digest_changed"
            case .tooLarge: return "runtime_resource_capacity_exceeded"
            }
        }
        if let cocoa = error as? CocoaError {
            switch cocoa.code {
            case .fileReadNoPermission: return "runtime_storage_read_denied"
            case .fileWriteNoPermission: return "runtime_storage_write_denied"
            case .fileNoSuchFile, .fileReadNoSuchFile: return "runtime_storage_path_missing"
            case .fileReadInvalidFileName: return "runtime_storage_path_invalid"
            case .fileWriteOutOfSpace: return "runtime_storage_capacity_exceeded"
            default: return "runtime_storage_cocoa_\(cocoa.code.rawValue)"
            }
        }
        let native = error as NSError
        if native.domain == NSPOSIXErrorDomain {
            return "runtime_storage_posix_\(native.code)"
        }
        if error is DecodingError { return "runtime_activation_decode_failed" }
        return "runtime_activation_failed"
    }

    private static func validatedProofURL(
        request: LocalMaxxingRuntimeUseRequest,
        artifactSHA256: String
    ) throws -> URL {
        guard LocalMaxxingRuntimeActivation.isSHA256(artifactSHA256) else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        let url = URL(fileURLWithPath: request.proofPath)
        let expectedName = "\(artifactSHA256).\(request.phase.rawValue).json"
        let parent = url.deletingLastPathComponent()
        guard request.proofPath.hasPrefix("/"), !request.proofPath.contains("\0"),
              url.path == request.proofPath, url.lastPathComponent == expectedName,
              parent.appendingPathComponent(expectedName).path == request.proofPath else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        let values: URLResourceValues
        do {
            values = try parent.resourceValues(forKeys: [
                .isAliasFileKey, .isDirectoryKey, .isSymbolicLinkKey,
            ])
        } catch {
            throw LocalMaxxingRuntimeUseError.proofParentInvalid
        }
        guard values.isDirectory == true, values.isSymbolicLink != true,
              values.isAliasFile != true,
              LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(parent) else {
            throw LocalMaxxingRuntimeUseError.proofParentInvalid
        }
        guard !FileManager.default.fileExists(atPath: url.path) else {
            throw LocalMaxxingRuntimeUseError.proofAlreadyExists
        }
        return url
    }

    private static func loadFixtures(
        contracts: [String: LocalMaxxingRuntimeUseFixture],
        paths: [String: String]
    ) throws -> [String: LocalMaxxingRuntimeUseFixturePayload] {
        guard Set(contracts.keys) == Set(paths.keys) else {
            throw LocalMaxxingRuntimeUseError.fixtureMissing
        }
        var result: [String: LocalMaxxingRuntimeUseFixturePayload] = [:]
        for fixtureID in contracts.keys.sorted() {
            guard let contract = contracts[fixtureID],
                  let path = paths[fixtureID] else {
                throw LocalMaxxingRuntimeUseError.fixtureMissing
            }
            result[fixtureID] = LocalMaxxingRuntimeUseFixturePayload(
                contract: contract,
                data: try readFixture(path, contract: contract)
            )
        }
        return result
    }

    static func readFixture(
        _ path: String,
        contract: LocalMaxxingRuntimeUseFixture
    ) throws -> Data {
        let rawComponents = path.split(
            separator: "/",
            omittingEmptySubsequences: false
        )
        let components = rawComponents.dropFirst().map(String.init)
        guard path.hasPrefix("/"), !path.contains("\0"),
              rawComponents.first?.isEmpty == true,
              !components.isEmpty,
              components.allSatisfy({
                  !$0.isEmpty && $0 != "." && $0 != ".."
              }) else {
            throw LocalMaxxingRuntimeUseError.fixtureInvalid
        }
        // Launch Services grants the selected document itself. Opening every
        // ancestor as a separate descriptor falls outside that file-scoped
        // extension even though opening this exact path is permitted. Keep the
        // final component non-following and bind the read with before/after
        // inode, size, timestamp, and digest checks below.
        let descriptor = path.withCString {
            Darwin.open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        }
        guard descriptor >= 0 else {
            throw LocalMaxxingRuntimeUseError.fixtureInvalid
        }
        defer { Darwin.close(descriptor) }
        var before = stat()
        guard Darwin.fstat(descriptor, &before) == 0,
              (before.st_mode & S_IFMT) == S_IFREG,
              before.st_size == Int64(contract.sizeBytes),
              before.st_size <= Int64(LocalMaxxingRuntimeUseFixture.maximumBytes) else {
            throw LocalMaxxingRuntimeUseError.fixtureMismatch
        }
        var data = Data(count: Int(before.st_size))
        let readAll = data.withUnsafeMutableBytes { buffer -> Bool in
            guard buffer.count == 0 || buffer.baseAddress != nil else { return false }
            var offset = 0
            while offset < buffer.count {
                guard let base = buffer.baseAddress else { return false }
                let count = Darwin.read(
                    descriptor,
                    base.advanced(by: offset),
                    buffer.count - offset
                )
                if count <= 0 { return false }
                offset += count
            }
            return true
        }
        var after = stat()
        guard readAll, Darwin.fstat(descriptor, &after) == 0,
              before.st_dev == after.st_dev, before.st_ino == after.st_ino,
              before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              LocalMaxxingRuntimeUsePlan.sha256(data) == contract.sha256 else {
            throw LocalMaxxingRuntimeUseError.fixtureMismatch
        }
        return data
    }

    @MainActor
    static func performWhenReady(
        _ step: LocalMaxxingRuntimeUseStep,
        webView: WKWebView,
        fixtures: [String: LocalMaxxingRuntimeUseFixturePayload] = [:],
        qualificationFixtureInstaller: (
            @MainActor (LocalMaxxingRuntimeUseFixturePayload) async throws -> Void
        )? = nil,
        attempts: Int = 1
    ) async throws {
        let attemptCount = max(1, attempts)
        var readinessError: LocalMaxxingRuntimeUseError?
        for attempt in 0..<attemptCount {
            do {
                try await perform(
                    step,
                    webView: webView,
                    fixtures: fixtures,
                    qualificationFixtureInstaller: qualificationFixtureInstaller
                )
                return
            } catch let error as LocalMaxxingRuntimeUseError
                where error == .controlMissing || error == .controlNotVisible {
                readinessError = error
                if attempt + 1 < attemptCount {
                    try await Task.sleep(nanoseconds: 50_000_000)
                }
            }
        }
        throw readinessError ?? LocalMaxxingRuntimeUseError.actionFailed
    }

    @MainActor
    static func perform(
        _ step: LocalMaxxingRuntimeUseStep,
        webView: WKWebView,
        fixtures: [String: LocalMaxxingRuntimeUseFixturePayload] = [:],
        qualificationFixtureInstaller: (
            @MainActor (LocalMaxxingRuntimeUseFixturePayload) async throws -> Void
        )? = nil
    ) async throws {
        switch step.kind {
        case "open", "relaunch", "close", "reopen":
            return
        case "export_approve":
            guard LocalMaxxingRuntimeExport.approveFixture(for: webView) else { throw LocalMaxxingRuntimeUseError.actionFailed }
            return
        case "clipboard_approve":
            guard LocalMaxxingRuntimeClipboard.approveFixture(for: webView) else { throw LocalMaxxingRuntimeUseError.actionFailed }
            return
        case "resize":
            guard let width = (step.arguments["width"] as? NSNumber)?.doubleValue,
                  let height = (step.arguments["height"] as? NSNumber)?.doubleValue,
                  let window = webView.window else {
                throw LocalMaxxingRuntimeUseError.actionFailed
            }
            window.setContentSize(NSSize(width: width, height: height))
            return
        case "reload":
            webView.reload()
            try await Task.sleep(nanoseconds: 250_000_000)
            for _ in 0..<100 {
                if let state = try? await webView.evaluateJavaScript(
                    "document.readyState"
                ) as? String, state == "complete" {
                    return
                }
                try await Task.sleep(nanoseconds: 50_000_000)
            }
            throw LocalMaxxingRuntimeUseError.actionFailed
        case "import_fixture":
            guard let fixtureID = step.arguments["fixture_id"] as? String,
                  let fixture = fixtures[fixtureID] else {
                throw LocalMaxxingRuntimeUseError.fixtureMissing
            }
            if let qualificationFixtureInstaller {
                guard let selector = step.arguments["selector"] as? String else {
                    throw LocalMaxxingRuntimeUseError.controlMissing
                }
                try await qualificationFixtureInstaller(fixture)
                try await perform(
                    LocalMaxxingRuntimeUseStep(
                        id: step.id,
                        kind: "click",
                        arguments: ["selector": selector]
                    ),
                    webView: webView,
                    fixtures: fixtures
                )
                return
            }
            try await importFixture(step, fixture: fixture, webView: webView)
            return
        default:
            break
        }
        let raw = try await webView.callAsyncJavaScript(
            actionScript,
            arguments: [
                "stepKind": step.kind,
                "stepArguments": step.arguments,
            ],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? [String: Any],
              let ok = result["ok"] as? Bool else {
            throw LocalMaxxingRuntimeUseError.actionFailed
        }
        guard ok else {
            let reason = result["reason"] as? String
            throw reason == LocalMaxxingRuntimeUseError.controlMissing.rawValue
                ? LocalMaxxingRuntimeUseError.controlMissing
                : reason == LocalMaxxingRuntimeUseError.controlNotVisible.rawValue
                    ? LocalMaxxingRuntimeUseError.controlNotVisible
                    : LocalMaxxingRuntimeUseError.actionFailed
        }
    }

    @MainActor
    private static func importFixture(
        _ step: LocalMaxxingRuntimeUseStep,
        fixture: LocalMaxxingRuntimeUseFixturePayload,
        webView: WKWebView
    ) async throws {
        let suffix: String
        switch fixture.contract.mediaType {
        case "text/csv": suffix = ".csv"
        case "application/json": suffix = ".json"
        case "text/tab-separated-values": suffix = ".tsv"
        case "text/plain": suffix = ".txt"
        default: suffix = ".fixture"
        }
        let raw = try await webView.callAsyncJavaScript(
            importFixtureScript,
            arguments: [
                "stepArguments": step.arguments,
                "fixtureBase64": fixture.data.base64EncodedString(),
                "fixtureMediaType": fixture.contract.mediaType,
                "fixtureName": "fixture-\(fixture.contract.id)\(suffix)",
                "fixtureSize": fixture.contract.sizeBytes,
            ],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? [String: Any],
              let ok = result["ok"] as? Bool else {
            throw LocalMaxxingRuntimeUseError.actionFailed
        }
        guard ok else {
            let reason = result["reason"] as? String
            throw reason == LocalMaxxingRuntimeUseError.controlMissing.rawValue
                ? LocalMaxxingRuntimeUseError.controlMissing
                : reason == LocalMaxxingRuntimeUseError.controlNotVisible.rawValue
                    ? LocalMaxxingRuntimeUseError.controlNotVisible
                    : LocalMaxxingRuntimeUseError.actionFailed
        }
    }

    @MainActor
    static func observeUntilMatched(
        _ step: LocalMaxxingRuntimeUseStep,
        webView: WKWebView,
        attempts: Int
    ) async throws -> LocalMaxxingRuntimeUseObservationEvidence {
        var last: LocalMaxxingRuntimeUseObservationEvidence?
        var delayedControlError: LocalMaxxingRuntimeUseError?
        let attemptCount = max(1, attempts)
        for index in 0..<attemptCount {
            do {
                let observed = try await observe(step, webView: webView)
                last = observed
                if observed.matched { return observed }
            } catch let error as LocalMaxxingRuntimeUseError
                where error == .controlMissing || error == .controlNotVisible {
                // Python-backed applications render after an asynchronous
                // Runtime bridge response. A selector that is not present or
                // visible yet is pending state, not a terminal observation,
                // until this bounded retry window is exhausted.
                delayedControlError = error
            }
            if index + 1 < attemptCount {
                try await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        if let last { return last }
        throw delayedControlError ?? LocalMaxxingRuntimeUseError.observationFailed
    }

    private static func booleanObservation(
        _ step: LocalMaxxingRuntimeUseStep,
        actual: Bool
    ) throws -> LocalMaxxingRuntimeUseObservationEvidence {
        try valueObservation(step, actual: actual)
    }

    private static func valueObservation(
        _ step: LocalMaxxingRuntimeUseStep,
        actual: Any
    ) throws -> LocalMaxxingRuntimeUseObservationEvidence {
        let expected = step.arguments["expected"] ?? NSNull()
        let actualJSON = try LocalMaxxingRuntimeUsePlan.canonicalJSON(actual)
        _ = try LocalMaxxingRuntimeUsePlan.canonicalJSON(expected)
        return LocalMaxxingRuntimeUseObservationEvidence(
            observationID: step.id,
            kind: step.kind,
            actualSHA256: LocalMaxxingRuntimeUsePlan.sha256(Data(actualJSON.utf8)),
            matched: LocalMaxxingRuntimeUsePlan.observationValuesEqual(
                actual,
                expected
            ),
            observedAtMS: timestampMS()
        )
    }

    @MainActor
    static func waitForApplicationQuiescence(
        idleCheckCount: Int = 10,
        maximumChecks: Int = 3_000,
        sleepNanoseconds: UInt64 = 10_000_000,
        hasActiveRequests: @MainActor () -> Bool
    ) async throws {
        guard idleCheckCount > 0, maximumChecks >= idleCheckCount else {
            throw LocalMaxxingRuntimeUseError.actionFailed
        }
        var consecutiveIdleChecks = 0
        for _ in 0..<maximumChecks {
            if hasActiveRequests() {
                consecutiveIdleChecks = 0
            } else {
                consecutiveIdleChecks += 1
                if consecutiveIdleChecks >= idleCheckCount { return }
            }
            if sleepNanoseconds > 0 {
                try await Task.sleep(nanoseconds: sleepNanoseconds)
            }
        }
        throw LocalMaxxingRuntimeUseError.actionFailed
    }

    @MainActor
    static func runtimeStorageObservationUntilMatched(
        _ step: LocalMaxxingRuntimeUseStep,
        provider: @MainActor () throws -> [String: Any],
        attempts: Int
    ) async throws -> LocalMaxxingRuntimeUseObservationEvidence {
        var last: LocalMaxxingRuntimeUseObservationEvidence?
        let attemptCount = max(1, attempts)
        for index in 0..<attemptCount {
            let observed = try valueObservation(step, actual: provider())
            last = observed
            if observed.matched { return observed }
            if index + 1 < attemptCount {
                try await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        return last!
    }

    @MainActor
    static func runtimePersistenceObservationUntilMatched(
        _ step: LocalMaxxingRuntimeUseStep,
        provider: @MainActor () throws -> [String: Any],
        attempts: Int
    ) async throws -> LocalMaxxingRuntimeUseObservationEvidence {
        guard let expected = step.arguments["expected"] as? [String: Any] else {
            throw LocalMaxxingRuntimeUseError.observationUnsupported
        }
        var last: LocalMaxxingRuntimeUseObservationEvidence?
        let attemptCount = max(1, attempts)
        for index in 0..<attemptCount {
            let snapshot = managedPersistenceSnapshot(
                try provider(),
                expected: expected
            )
            let observed = try valueObservation(step, actual: snapshot)
            last = observed
            if observed.matched { return observed }
            if index + 1 < attemptCount {
                try await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        return last!
    }

    static func managedPersistenceSnapshot(
        _ snapshot: [String: Any],
        expected: [String: Any]
    ) -> [String: Any] {
        var projected: [String: Any] = [:]
        for (key, expectedValue) in expected {
            let pluralKey = key.hasSuffix("s") ? nil : "\(key)s"
            let candidate = pluralKey.flatMap { snapshot[$0] } ?? snapshot[key]
            if expectedValue is [String: Any],
               let records = candidate as? [Any], records.count == 1 {
                projected[key] = records[0]
            } else if let candidate {
                projected[key] = candidate
            } else {
                projected[key] = NSNull()
            }
        }
        return projected
    }

    static func reopenInitialDataHandoff(
        phase: LocalMaxxingRuntimeUsePhase,
        persistenceExpectation: String,
        firstInitialData: [String: Any],
        reopenInitialData: [String: Any]
    ) -> [String: Any]? {
        guard phase == .first,
              persistenceExpectation == "preserve",
              !reopenInitialData.isEmpty,
              !LocalMaxxingRuntimeUsePlan.observationValuesEqual(
                  firstInitialData,
                  reopenInitialData
              ) else {
            return nil
        }
        return reopenInitialData
    }

    @MainActor
    static func observe(
        _ step: LocalMaxxingRuntimeUseStep,
        webView: WKWebView
    ) async throws -> LocalMaxxingRuntimeUseObservationEvidence {
        if step.kind == "assert_download" || step.kind == "assert_clipboard" {
            let actual: Any
            if step.kind == "assert_download" {
                if let observed = try LocalMaxxingRuntimeExport.observation(for: webView) { actual = observed }
                else { actual = NSNull() }
            } else if let observed = LocalMaxxingRuntimeClipboard.observation(for: webView) { actual = observed }
            else { actual = NSNull() }
            let serialized = try LocalMaxxingRuntimeUsePlan.canonicalJSON(actual)
            return LocalMaxxingRuntimeUseObservationEvidence(observationID: step.id, kind: step.kind,
                actualSHA256: LocalMaxxingRuntimeUsePlan.sha256(Data(serialized.utf8)),
                matched: LocalMaxxingRuntimeUsePlan.observationValuesEqual(actual, step.arguments["expected"] ?? NSNull()),
                observedAtMS: timestampMS())
        }
        let raw = try await webView.callAsyncJavaScript(
            step.kind == "assert_layout" ? LocalMaxxingRuntimeLayout.script : observationScript,
            arguments: [
                "stepKind": step.kind,
                "stepArguments": step.arguments,
            ],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? [String: Any],
              let ok = result["ok"] as? Bool,
              result.keys.contains("actual") else {
            throw LocalMaxxingRuntimeUseError.observationFailed
        }
        if !ok, let reason = result["reason"] as? String {
            if reason == LocalMaxxingRuntimeUseError.controlMissing.rawValue {
                throw LocalMaxxingRuntimeUseError.controlMissing
            }
            if reason == LocalMaxxingRuntimeUseError.controlNotVisible.rawValue {
                throw LocalMaxxingRuntimeUseError.controlNotVisible
            }
            if reason == LocalMaxxingRuntimeUseError.observationUnsupported.rawValue {
                throw LocalMaxxingRuntimeUseError.observationUnsupported
            }
        }
        let actual = result["actual"] ?? NSNull()
        let actualJSON = try LocalMaxxingRuntimeUsePlan.canonicalJSON(actual)
        let actualSHA256 = LocalMaxxingRuntimeUsePlan.sha256(Data(actualJSON.utf8))
        if !ok {
            return LocalMaxxingRuntimeUseObservationEvidence(
                observationID: step.id,
                kind: step.kind,
                actualSHA256: actualSHA256,
                matched: false,
                observedAtMS: timestampMS()
            )
        }
        let expected = step.arguments["expected"] ?? NSNull()
        let matched: Bool
        if step.kind == "assert_numeric",
           let actualNumber = (actual as? NSNumber)?.doubleValue,
           let expectedNumber = (expected as? NSNumber)?.doubleValue,
           let tolerance = (step.arguments["tolerance"] as? NSNumber)?.doubleValue {
            matched = abs(actualNumber - expectedNumber) <= tolerance
        } else {
            _ = try LocalMaxxingRuntimeUsePlan.canonicalJSON(expected)
            matched = LocalMaxxingRuntimeUsePlan.observationValuesEqual(
                actual,
                expected
            )
        }
        return LocalMaxxingRuntimeUseObservationEvidence(
            observationID: step.id,
            kind: step.kind,
            actualSHA256: actualSHA256,
            matched: matched,
            observedAtMS: timestampMS()
        )
    }

    @MainActor
    private static func storageSnapshot(
        _ webView: WKWebView
    ) async throws -> [String: Any] {
        let raw = try await webView.callAsyncJavaScript(
            storageSnapshotScript,
            arguments: [:],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? [String: Any] else {
            throw LocalMaxxingRuntimeUseError.persistenceFailed
        }
        return result
    }

    private static func storageSnapshotSHA256(
        _ snapshot: [String: Any]
    ) throws -> String {
        LocalMaxxingRuntimeUsePlan.sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(snapshot).utf8)
        )
    }

    @MainActor
    private static func writePersistenceChallenge(
        _ webView: WKWebView,
        challenge: String
    ) async throws -> Bool {
        let raw = try await webView.callAsyncJavaScript(
            persistenceChallengeWriteScript,
            arguments: ["challenge": challenge],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? Bool else {
            throw LocalMaxxingRuntimeUseError.persistenceFailed
        }
        return result
    }

    @MainActor
    private static func persistenceChallengeMatches(
        _ webView: WKWebView,
        challenge: String
    ) async throws -> Bool {
        let raw = try await webView.callAsyncJavaScript(
            persistenceChallengeReadScript,
            arguments: ["challenge": challenge],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let result = raw as? Bool else {
            throw LocalMaxxingRuntimeUseError.persistenceFailed
        }
        return result
    }

    @MainActor
    private static func removePersistenceChallenge(
        _ webView: WKWebView,
        challenge: String
    ) async throws {
        _ = try await webView.callAsyncJavaScript(
            persistenceChallengeRemoveScript,
            arguments: ["challenge": challenge],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
    }

    @MainActor
    private static func networkViolationCount(_ webView: WKWebView) async throws -> Int {
        let raw = try await webView.callAsyncJavaScript(
            networkScript,
            arguments: [:],
            in: nil,
            contentWorld: WKContentWorld.world(
                name: "ai.localmaxxing.runtime.use"
            )
        )
        guard let number = raw as? NSNumber else {
            throw LocalMaxxingRuntimeUseError.networkRequest
        }
        return number.intValue
    }

    private static func timestampMS() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    private static let actionScript = #"""
        const kind = stepKind;
        const args = stepArguments;
        const query = (selector) => Document.prototype.querySelector.call(document, selector);
        const rendered = (element) => {
          if (!element || !element.isConnected) return false;
          let current = element;
          while (current) {
            const style = getComputedStyle(current);
            if (style.display === "none" || style.visibility === "hidden"
                || style.visibility === "collapse" || Number(style.opacity || "1") <= 0
                || style.contentVisibility === "hidden" || current.hidden) return false;
            const root = current.getRootNode && current.getRootNode();
            current = current.parentElement || (root && root.host) || null;
          }
          const rect = element.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0;
        };
        const visible = (element) => {
          if (!rendered(element)) return false;
          const rect = element.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0 || rect.bottom <= 0 || rect.right <= 0
              || rect.top >= innerHeight || rect.left >= innerWidth) return false;
          const x = Math.max(0, Math.min(innerWidth - 1, rect.left + rect.width / 2));
          const y = Math.max(0, Math.min(innerHeight - 1, rect.top + rect.height / 2));
          const hit = document.elementFromPoint(x, y);
          return Boolean(hit && (hit === element || element.contains(hit)));
        };
        const interactive = (element) => {
          if (!visible(element)) return false;
          if (element.matches(":disabled") || element.readOnly
              || element.getAttribute("aria-disabled") === "true"
              || element.closest("[inert]") || getComputedStyle(element).pointerEvents === "none") {
            return false;
          }
          return true;
        };
        const element = args.selector ? query(args.selector) : null;
        if (args.selector && !element) return {ok: false, reason: "use_control_missing"};
        // Scrolling is bounded host actionability recovery, not permission to
        // force hidden/disabled controls or to act on a replacement element.
        if (element && rendered(element) && !element.matches(":disabled")
            && !element.readOnly && element.getAttribute("aria-disabled") !== "true"
            && !element.closest("[inert]") && getComputedStyle(element).pointerEvents !== "none") {
          const before = element.getBoundingClientRect();
          if (kind !== "scroll" && (!visible(element) || before.top < 0 || before.left < 0
              || before.bottom > innerHeight || before.right > innerWidth)) {
            Element.prototype.scrollIntoView.call(element, {block: "center", inline: "nearest", behavior: "instant"});
            let previous = element.getBoundingClientRect();
            let stable = false;
            for (let frame = 0; frame < 3; frame++) {
              await new Promise(resolve => setTimeout(resolve, 16));
              if (query(args.selector) !== element || !rendered(element)) break;
              const current = element.getBoundingClientRect();
              if (["top", "left", "width", "height"].every(key => Math.abs(current[key] - previous[key]) < 1)) {
                stable = true;
                break;
              }
              previous = current;
            }
            if (!stable) return {ok: false, reason: "use_control_not_visible"};
          }
        }
        if (kind === "scroll") {
          Element.prototype.scrollIntoView.call(element, {block: "center", inline: "nearest", behavior: "instant"});
          return visible(element) ? {ok: true} : {ok: false, reason: "use_control_not_visible"};
        }
        if (args.selector && !interactive(element)) {
          return {ok: false, reason: "use_control_not_visible"};
        }
        if (kind === "fill") {
          element.focus(); element.value = args.value;
          element.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertText", data: args.value}));
          element.dispatchEvent(new Event("change", {bubbles: true}));
        } else if (kind === "click" || kind === "export") {
          element.focus(); element.click();
        } else if (kind === "select") {
          element.focus(); element.value = args.value;
          element.dispatchEvent(new Event("input", {bubbles: true}));
          element.dispatchEvent(new Event("change", {bubbles: true}));
        } else if (kind === "set_checked") {
          element.focus(); element.checked = args.checked;
          element.dispatchEvent(new Event("input", {bubbles: true}));
          element.dispatchEvent(new Event("change", {bubbles: true}));
        } else if (kind === "press_key") {
          const target = element || document.activeElement;
          if (!target) return {ok: false, reason: "use_control_missing"};
          if (!interactive(target)) return {ok: false, reason: "use_control_not_visible"};
          target.focus();
          target.dispatchEvent(new KeyboardEvent("keydown", {key: args.key, bubbles: true}));
          target.dispatchEvent(new KeyboardEvent("keyup", {key: args.key, bubbles: true}));
          if (args.key === "Enter" && target.form) target.form.requestSubmit();
        } else {
          return {ok: false, reason: "use_action_failed"};
        }
        return {ok: true};
        """#

    private static let importFixtureScript = #"""
        const args = stepArguments;
        const query = (selector) => Document.prototype.querySelector.call(document, selector);
        const rendered = (element) => {
          if (!element || !element.isConnected) return false;
          let current = element;
          while (current) {
            const style = getComputedStyle(current);
            if (style.display === "none" || style.visibility === "hidden"
                || style.visibility === "collapse" || Number(style.opacity || "1") <= 0
                || style.contentVisibility === "hidden" || current.hidden) return false;
            const root = current.getRootNode && current.getRootNode();
            current = current.parentElement || (root && root.host) || null;
          }
          const rect = element.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0;
        };
        const visible = (element) => {
          if (!rendered(element)) return false;
          const rect = element.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0 || rect.bottom <= 0 || rect.right <= 0
              || rect.top >= innerHeight || rect.left >= innerWidth) return false;
          const x = Math.max(0, Math.min(innerWidth - 1, rect.left + rect.width / 2));
          const y = Math.max(0, Math.min(innerHeight - 1, rect.top + rect.height / 2));
          const hit = document.elementFromPoint(x, y);
          return Boolean(hit && (hit === element || element.contains(hit)));
        };
        const eligible = (element) => Boolean(
          element && element instanceof HTMLInputElement && element.type === "file"
          && rendered(element) && !element.matches(":disabled")
          && element.getAttribute("aria-disabled") !== "true"
          && !element.closest("[inert]")
          && getComputedStyle(element).pointerEvents !== "none"
        );
        let element = args.selector ? query(args.selector) : null;
        if (!args.selector) {
          const inputs = Array.from(document.querySelectorAll('input[type="file"]'))
            .filter(eligible);
          const onScreen = inputs.filter(visible);
          if (onScreen.length === 1) element = onScreen[0];
          else if (inputs.length === 1) element = inputs[0];
        }
        if (!element) return {ok: false, reason: "use_control_missing"};
        if (!eligible(element)) return {ok: false, reason: "use_control_not_visible"};
        if (!visible(element)) {
          Element.prototype.scrollIntoView.call(element, {block: "center", inline: "nearest", behavior: "instant"});
          let previous = element.getBoundingClientRect();
          let stable = false;
          for (let frame = 0; frame < 3; frame++) {
            await new Promise(resolve => setTimeout(resolve, 16));
            if ((args.selector && query(args.selector) !== element) || !eligible(element)) break;
            const current = element.getBoundingClientRect();
            if (["top", "left", "width", "height"].every(key => Math.abs(current[key] - previous[key]) < 1)) {
              stable = true;
              break;
            }
            previous = current;
          }
          if (!stable) return {ok: false, reason: "use_control_not_visible"};
        }
        if (!visible(element)) return {ok: false, reason: "use_control_not_visible"};
        try {
          const binary = atob(fixtureBase64);
          const bytes = new Uint8Array(binary.length);
          for (let index = 0; index < binary.length; index += 1) {
            bytes[index] = binary.charCodeAt(index);
          }
          if (bytes.byteLength !== fixtureSize) {
            return {ok: false, reason: "use_action_failed"};
          }
          const file = new File([bytes], fixtureName, {type: fixtureMediaType});
          const transfer = new DataTransfer();
          transfer.items.add(file);
          const descriptor = Object.getOwnPropertyDescriptor(
            HTMLInputElement.prototype, "files"
          );
          if (!descriptor || typeof descriptor.set !== "function") {
            return {ok: false, reason: "use_action_failed"};
          }
          descriptor.set.call(element, transfer.files);
          element.dispatchEvent(new Event("input", {bubbles: true}));
          element.dispatchEvent(new Event("change", {bubbles: true}));
          const selected = element.files && element.files[0];
          if (!selected || selected.size !== fixtureSize
              || selected.type !== fixtureMediaType) {
            return {ok: false, reason: "use_action_failed"};
          }
        } catch (_) {
          return {ok: false, reason: "use_action_failed"};
        }
        return {ok: true};
        """#

    private static let observationScript = #"""
        const kind = stepKind;
        const args = stepArguments;
        const query = (selector) => Document.prototype.querySelector.call(document, selector);
        const visible = (element) => {
          if (!element || !element.isConnected) return false;
          let current = element;
          while (current) {
            const style = getComputedStyle(current);
            if (style.display === "none" || style.visibility === "hidden"
                || style.visibility === "collapse" || Number(style.opacity || "1") <= 0
                || style.contentVisibility === "hidden" || current.hidden) return false;
            const root = current.getRootNode && current.getRootNode();
            current = current.parentElement || (root && root.host) || null;
          }
          const rect = element.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0 || rect.bottom <= 0 || rect.right <= 0
              || rect.top >= innerHeight || rect.left >= innerWidth) return false;
          const x = Math.max(0, Math.min(innerWidth - 1, rect.left + rect.width / 2));
          const y = Math.max(0, Math.min(innerHeight - 1, rect.top + rect.height / 2));
          const hit = document.elementFromPoint(x, y);
          return Boolean(hit && (hit === element || element.contains(hit)));
        };
        const element = args.selector ? query(args.selector) : null;
        if (args.selector && !element && kind !== "assert_visible") {
          return {ok: false, reason: "use_control_missing", actual: null};
        }
        if (args.selector && kind !== "assert_visible" && !visible(element)) {
          return {ok: false, reason: "use_control_not_visible", actual: null};
        }
        let actual;
        if (kind === "assert_visible") actual = visible(element);
        else if (kind === "assert_text") actual = (element.textContent || "").trim();
        else if (kind === "assert_value") actual = String(element.value ?? "");
        else if (kind === "assert_checked") actual = Boolean(element.checked);
        else if (kind === "assert_numeric") {
          actual = Number(String(element.value ?? element.textContent ?? "").replace(/[^0-9eE+.-]/g, ""));
          if (!Number.isFinite(actual)) return {ok: false, actual: null};
        } else if (kind === "assert_attribute") actual = element.getAttribute(args.attribute);
        else if (kind === "assert_table") {
          const rows = Array.from(element.rows || element.querySelectorAll("tr"))
            .map(row => Array.from(row.cells || row.querySelectorAll("th,td"))
              .map(cell => (cell.textContent || "").trim()));
          if (Array.isArray(args.expected)) actual = rows;
          else {
            actual = {};
            for (const key of Object.keys(args.expected || {})) {
              if (key === "rows") actual.rows = rows.length;
              else if (key === "columns") actual.columns = rows.reduce((n, row) => Math.max(n, row.length), 0);
              else if (key === "cells") actual.cells = rows;
            }
          }
        } else if (kind === "assert_chart_data") {
          const source = element.getAttribute("data-omx-chart-data") || "null";
          try { actual = JSON.parse(source); } catch (_) { return {ok: false, actual: null}; }
        } else if (kind === "assert_accessible") {
          const label = element.getAttribute("aria-label")
            || (element.labels && element.labels[0] && element.labels[0].textContent.trim())
            || element.getAttribute("title") || (element.textContent || "").trim();
          if (typeof args.expected === "string") actual = label;
          else {
            actual = {};
            for (const key of Object.keys(args.expected || {})) {
              if (key === "name" || key === "label") actual[key] = label;
              else if (key === "role") actual.role = element.getAttribute("role") || element.tagName.toLowerCase();
              else if (key === "keyboard_operable") {
                const tag = element.tagName.toLowerCase();
                const role = element.getAttribute("role") || "";
                const nativeKeyboardControl = ["button", "input", "select", "textarea", "summary"].includes(tag)
                  || (tag === "a" && element.hasAttribute("href"));
                const interactiveRole = ["button", "checkbox", "link", "menuitem", "option", "radio", "slider", "spinbutton", "switch", "tab", "textbox"].includes(role);
                actual.keyboard_operable = !Boolean(element.disabled)
                  && (nativeKeyboardControl || interactiveRole || element.tabIndex >= 0);
              }
              else if (key === "live") actual.live = element.getAttribute("aria-live");
              else if (key === "final_text") actual.final_text = (element.textContent || "").trim();
              else if (key === "announcements") {
                const source = element.getAttribute("data-omx-announcements") || "[]";
                try { actual.announcements = JSON.parse(source); }
                catch (_) { return {ok: false, actual: null}; }
              }
            }
          }
        } else if (kind === "assert_storage") {
          actual = {};
          for (const key of Object.keys(args.expected || {})) {
            const raw = localStorage.getItem(key);
            if (raw === null) actual[key] = null;
            else { try { actual[key] = JSON.parse(raw); } catch (_) { actual[key] = raw; } }
          }
        } else if (kind === "assert_persistence") {
          const tabs = Array.from(document.querySelectorAll('[role="tab"][data-omx]'));
          const selected = tabs.find(tab => tab.getAttribute("aria-selected") === "true");
          actual = {};
          for (const key of Object.keys(args.expected || {})) {
            if (key === "preserved") actual.preserved = true;
            else if (key === "selected_tab_id") {
              actual.selected_tab_id = selected ? selected.getAttribute("data-omx") : null;
            } else if (key === "tab_count") actual.tab_count = tabs.length;
            else if (key === "ordered_tab_ids") {
              actual.ordered_tab_ids = tabs.map(tab => tab.getAttribute("data-omx"));
            } else {
              const raw = localStorage.getItem(key);
              if (raw === null) actual[key] = null;
              else { try { actual[key] = JSON.parse(raw); } catch (_) { actual[key] = raw; } }
            }
          }
        } else return {ok: false, reason: "use_observation_unsupported", actual: null};
        return {ok: true, actual};
        """#

    private static let networkScript = #"""
        const allowed = ["app-resource:", "data:", "blob:", "about:"];
        return performance.getEntriesByType("resource")
          .map(entry => String(entry.name || ""))
          .filter(name => !allowed.some(prefix => name.startsWith(prefix))).length;
        """#

    private static let storageSnapshotScript = #"""
        const result = {};
        const keys = [];
        for (let index = 0; index < localStorage.length; index += 1) {
          const key = localStorage.key(index);
          if (typeof key === "string") keys.push(key);
        }
        keys.sort();
        for (const key of keys) result[key] = localStorage.getItem(key);
        return result;
        """#

    private static let persistenceChallengeWriteScript = #"""
        const key = "__localmaxxing_use_" + challenge;
        localStorage.setItem(key, challenge);
        return localStorage.getItem(key) === challenge;
        """#

    private static let persistenceChallengeReadScript = #"""
        const key = "__localmaxxing_use_" + challenge;
        return localStorage.getItem(key) === challenge;
        """#

    private static let persistenceChallengeRemoveScript = #"""
        const key = "__localmaxxing_use_" + challenge;
        localStorage.removeItem(key);
        return true;
        """#
}

enum LocalMaxxingRuntimeViewerCapability: String, CaseIterable, Hashable, Sendable {
    case sidebar
    case search
    case zoom
    case readingTheme
    case bookmark
    case exportPrimary
    case exportSupporting
    case exportSelection
    case inspector
}

enum LocalMaxxingRuntimeViewerCommand: Equatable, Sendable {
    case search(String)
    case zoomIn
    case zoomOut
    case readingTheme(Int)
    case bookmark
    case exportPrimary
    case exportSupporting
    case exportSelection

    var capability: LocalMaxxingRuntimeViewerCapability {
        switch self {
        case .search:
            return .search
        case .zoomIn, .zoomOut:
            return .zoom
        case .readingTheme:
            return .readingTheme
        case .bookmark:
            return .bookmark
        case .exportPrimary:
            return .exportPrimary
        case .exportSupporting:
            return .exportSupporting
        case .exportSelection:
            return .exportSelection
        }
    }
}

struct LocalMaxxingRuntimeInspectorItem: Equatable, Sendable {
    let label: String
    let value: String
}

@MainActor
protocol LocalMaxxingRuntimeViewerCommandHandling: AnyObject {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> { get }
    var viewerSidebarController: NSViewController? { get }
    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] { get }
    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand)
}

extension LocalMaxxingRuntimeViewerCommandHandling {
    var viewerSidebarController: NSViewController? { nil }
    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] { [] }

    func supportsViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) -> Bool {
        viewerCapabilities.contains(command.capability)
    }
}

@MainActor
struct LocalMaxxingRuntimeRenderSession {
    let profile: String
    let contentController: NSViewController
    let commandHandler: any LocalMaxxingRuntimeViewerCommandHandling

    var capabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        commandHandler.viewerCapabilities
    }
}

enum LocalMaxxingRuntimeViewerProfileContract {
    static let capabilities: [String: Set<LocalMaxxingRuntimeViewerCapability>] = [
        "reader-v1": [
            .sidebar, .search, .zoom, .readingTheme, .bookmark,
            .exportPrimary, .inspector,
        ],
        "document-v1": [.search, .zoom, .exportPrimary, .inspector],
        "research-report-v1": [
            .sidebar, .search, .zoom, .exportPrimary, .exportSupporting,
            .inspector,
        ],
        "data-explorer-v1": [.search, .exportPrimary, .inspector],
        "media-viewer-v1": [.exportPrimary, .inspector],
        "collection-v1": [.sidebar, .exportSelection, .inspector],
        "artifact-browser-v1": [.exportPrimary, .inspector],
    ]
}

enum LocalMaxxingRuntimePresentationState {
    private static func identityDigest(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }

    static func stableKey(appID: String, component: String) -> String {
        "LocalMaxxing.Runtime.Viewer.\(identityDigest(appID)).\(component)"
    }

    static func anchorKey(
        appID: String,
        artifactSHA256: String,
        component: String
    ) -> String {
        "\(stableKey(appID: appID, component: "artifact"))"
            + ".\(artifactSHA256).\(component)"
    }
}

@MainActor
final class LocalMaxxingRuntimeViewerShellViewController: NSViewController {
    let activation: LocalMaxxingRuntimeActivation
    let session: LocalMaxxingRuntimeRenderSession

    private let horizontalSplit = NSSplitView()
    private let contentAndInspectorSplit = NSSplitView()
    private let inspectorController = NSViewController()
    private var sidebarVisible = true
    private var inspectorVisible = false

    init(
        activation: LocalMaxxingRuntimeActivation,
        session: LocalMaxxingRuntimeRenderSession
    ) {
        self.activation = activation
        self.session = session
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor

        addChild(session.contentController)
        contentAndInspectorSplit.isVertical = true
        contentAndInspectorSplit.dividerStyle = .thin
        contentAndInspectorSplit.translatesAutoresizingMaskIntoConstraints = false
        contentAndInspectorSplit.addArrangedSubview(session.contentController.view)

        inspectorController.view = makeInspectorView()
        addChild(inspectorController)
        contentAndInspectorSplit.addArrangedSubview(inspectorController.view)

        horizontalSplit.isVertical = true
        horizontalSplit.dividerStyle = .thin
        horizontalSplit.translatesAutoresizingMaskIntoConstraints = false
        if let sidebar = session.commandHandler.viewerSidebarController,
           session.capabilities.contains(.sidebar) {
            addChild(sidebar)
            horizontalSplit.addArrangedSubview(sidebar.view)
        } else {
            sidebarVisible = false
        }
        horizontalSplit.addArrangedSubview(contentAndInspectorSplit)
        root.addSubview(horizontalSplit)
        NSLayoutConstraint.activate([
            horizontalSplit.topAnchor.constraint(equalTo: root.topAnchor),
            horizontalSplit.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            horizontalSplit.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            horizontalSplit.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            inspectorController.view.widthAnchor.constraint(greaterThanOrEqualToConstant: 220),
            inspectorController.view.widthAnchor.constraint(lessThanOrEqualToConstant: 340),
        ])
        view = root

        restorePresentationState()
        setInspectorVisible(inspectorVisible, persist: false)
        setSidebarVisible(sidebarVisible, persist: false)
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        view.window?.makeFirstResponder(session.contentController.view)
    }

    func supports(_ capability: LocalMaxxingRuntimeViewerCapability) -> Bool {
        session.capabilities.contains(capability)
    }

    func perform(_ command: LocalMaxxingRuntimeViewerCommand) {
        guard session.commandHandler.supportsViewerCommand(command) else {
            NSSound.beep()
            return
        }
        session.commandHandler.performViewerCommand(command)
    }

    func toggleSidebar() {
        setSidebarVisible(!sidebarVisible, persist: true)
    }

    func toggleInspector() {
        setInspectorVisible(!inspectorVisible, persist: true)
    }

    private func setSidebarVisible(_ visible: Bool, persist: Bool) {
        guard supports(.sidebar), horizontalSplit.arrangedSubviews.count > 1 else {
            sidebarVisible = false
            return
        }
        sidebarVisible = visible
        let sidebar = horizontalSplit.arrangedSubviews[0]
        horizontalSplit.setPosition(visible ? 240 : 0, ofDividerAt: 0)
        sidebar.isHidden = !visible
        if persist {
            UserDefaults.standard.set(
                visible,
                forKey: LocalMaxxingRuntimePresentationState.stableKey(
                    appID: activation.appID,
                    component: "sidebar-visible"
                )
            )
        }
    }

    private func setInspectorVisible(_ visible: Bool, persist: Bool) {
        guard supports(.inspector), contentAndInspectorSplit.arrangedSubviews.count == 2 else {
            inspectorVisible = false
            return
        }
        inspectorVisible = visible
        let inspector = contentAndInspectorSplit.arrangedSubviews[1]
        inspector.isHidden = !visible
        if visible {
            let width = max(220, min(340, view.bounds.width * 0.28))
            contentAndInspectorSplit.setPosition(
                max(320, view.bounds.width - width),
                ofDividerAt: 0
            )
        }
        if persist {
            UserDefaults.standard.set(
                visible,
                forKey: LocalMaxxingRuntimePresentationState.stableKey(
                    appID: activation.appID,
                    component: "inspector-visible"
                )
            )
        }
    }

    private func restorePresentationState() {
        let defaults = UserDefaults.standard
        let sidebarKey = LocalMaxxingRuntimePresentationState.stableKey(
            appID: activation.appID,
            component: "sidebar-visible"
        )
        let inspectorKey = LocalMaxxingRuntimePresentationState.stableKey(
            appID: activation.appID,
            component: "inspector-visible"
        )
        sidebarVisible = defaults.object(forKey: sidebarKey) == nil
            ? supports(.sidebar)
            : defaults.bool(forKey: sidebarKey)
        inspectorVisible = defaults.object(forKey: inspectorKey) == nil
            ? false
            : defaults.bool(forKey: inspectorKey)
    }

    private func makeInspectorView() -> NSView {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 18, bottom: 20, right: 18)
        stack.translatesAutoresizingMaskIntoConstraints = false

        let heading = NSTextField(labelWithString: "Information")
        heading.font = .systemFont(ofSize: 16, weight: .semibold)
        stack.addArrangedSubview(heading)

        let baseItems = [
            LocalMaxxingRuntimeInspectorItem(label: "Title", value: activation.name),
            LocalMaxxingRuntimeInspectorItem(label: "Version", value: activation.version),
            LocalMaxxingRuntimeInspectorItem(
                label: "Status",
                value: activation.productReady ? "Verified result" : "Verified preview"
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Network",
                value: activation.networkPolicy == "none" ? "Offline" : activation.networkPolicy
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Package",
                value: String(activation.artifactSHA256.prefix(16))
            ),
        ]
        for item in baseItems + session.commandHandler.viewerInspectorItems {
            let group = NSStackView()
            group.orientation = .vertical
            group.alignment = .leading
            group.spacing = 2
            let label = NSTextField(labelWithString: item.label)
            label.font = .systemFont(ofSize: 11, weight: .medium)
            label.textColor = .secondaryLabelColor
            let value = NSTextField(wrappingLabelWithString: item.value)
            value.font = .systemFont(ofSize: 13)
            value.maximumNumberOfLines = 3
            value.lineBreakMode = .byTruncatingTail
            value.toolTip = item.value
            group.addArrangedSubview(label)
            group.addArrangedSubview(value)
            stack.addArrangedSubview(group)
        }

        root.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: root.topAnchor),
            stack.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
        ])
        return root
    }
}

@MainActor
final class LocalMaxxingRuntimeViewerToolbarController: NSObject, NSToolbarDelegate,
    NSSearchFieldDelegate
{
    private enum Identifier {
        static let sidebar = NSToolbarItem.Identifier("ai.localmaxxing.runtime.sidebar")
        static let search = NSToolbarItem.Identifier("ai.localmaxxing.runtime.search")
        static let zoom = NSToolbarItem.Identifier("ai.localmaxxing.runtime.zoom")
        static let theme = NSToolbarItem.Identifier("ai.localmaxxing.runtime.theme")
        static let bookmark = NSToolbarItem.Identifier("ai.localmaxxing.runtime.bookmark")
        static let export = NSToolbarItem.Identifier("ai.localmaxxing.runtime.export")
        static let inspector = NSToolbarItem.Identifier("ai.localmaxxing.runtime.inspector")
    }

    private weak var shell: LocalMaxxingRuntimeViewerShellViewController?
    private weak var window: NSWindow?
    private weak var searchField: NSSearchField?
    let toolbar = NSToolbar(identifier: "ai.localmaxxing.runtime.viewer-toolbar")

    init(shell: LocalMaxxingRuntimeViewerShellViewController, window: NSWindow) {
        self.shell = shell
        self.window = window
        super.init()
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = false
        toolbar.autosavesConfiguration = false
        window.toolbarStyle = .unified
        window.toolbar = toolbar
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        var values: [NSToolbarItem.Identifier] = []
        if shell?.supports(.sidebar) == true { values.append(Identifier.sidebar) }
        values.append(.flexibleSpace)
        if shell?.supports(.search) == true { values.append(Identifier.search) }
        if shell?.supports(.zoom) == true { values.append(Identifier.zoom) }
        if shell?.supports(.readingTheme) == true { values.append(Identifier.theme) }
        if shell?.supports(.bookmark) == true { values.append(Identifier.bookmark) }
        if shell?.supports(.exportPrimary) == true
            || shell?.supports(.exportSupporting) == true
            || shell?.supports(.exportSelection) == true {
            values.append(Identifier.export)
        }
        if shell?.supports(.inspector) == true { values.append(Identifier.inspector) }
        return values
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [
            Identifier.sidebar, .flexibleSpace, Identifier.search,
            Identifier.zoom, Identifier.theme, Identifier.bookmark,
            Identifier.export, Identifier.inspector,
        ]
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case Identifier.sidebar:
            return buttonItem(
                identifier: itemIdentifier,
                label: "Sidebar",
                symbol: "sidebar.left",
                action: #selector(toggleSidebar)
            )
        case Identifier.search:
            let item = NSSearchToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Search"
            item.searchField.placeholderString = "Search"
            item.searchField.delegate = self
            item.searchField.sendsSearchStringImmediately = false
            searchField = item.searchField
            return item
        case Identifier.zoom:
            let item = NSToolbarItemGroup(itemIdentifier: itemIdentifier)
            item.label = "Text Size"
            item.subitems = [
                buttonItem(
                    identifier: NSToolbarItem.Identifier("ai.localmaxxing.runtime.zoom-out"),
                    label: "Zoom Out",
                    symbol: "minus.magnifyingglass",
                    action: #selector(zoomOut)
                ),
                buttonItem(
                    identifier: NSToolbarItem.Identifier("ai.localmaxxing.runtime.zoom-in"),
                    label: "Zoom In",
                    symbol: "plus.magnifyingglass",
                    action: #selector(zoomIn)
                ),
            ]
            return item
        case Identifier.theme:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Theme"
            let picker = NSPopUpButton()
            picker.addItems(withTitles: ["System", "Light", "Sepia", "Dark"])
            picker.target = self
            picker.action = #selector(changeTheme(_:))
            picker.toolTip = "Reading theme"
            item.view = picker
            return item
        case Identifier.bookmark:
            return buttonItem(
                identifier: itemIdentifier,
                label: "Bookmark",
                symbol: "bookmark",
                action: #selector(bookmark)
            )
        case Identifier.export:
            return buttonItem(
                identifier: itemIdentifier,
                label: "Export Original",
                symbol: "square.and.arrow.up",
                action: #selector(exportOriginal)
            )
        case Identifier.inspector:
            return buttonItem(
                identifier: itemIdentifier,
                label: "Information",
                symbol: "info.circle",
                action: #selector(toggleInspector)
            )
        default:
            return nil
        }
    }

    func focusSearch() {
        guard shell?.supports(.search) == true, let searchField else {
            NSSound.beep()
            return
        }
        window?.makeFirstResponder(searchField)
    }

    func controlTextDidEndEditing(_ obj: Notification) {
        shell?.perform(.search(searchField?.stringValue ?? ""))
    }

    private func buttonItem(
        identifier: NSToolbarItem.Identifier,
        label: String,
        symbol: String,
        action: Selector
    ) -> NSToolbarItem {
        let item = NSToolbarItem(itemIdentifier: identifier)
        item.label = label
        item.toolTip = label
        let button = NSButton(
            image: NSImage(systemSymbolName: symbol, accessibilityDescription: label)
                ?? NSImage(),
            target: self,
            action: action
        )
        button.bezelStyle = .texturedRounded
        item.view = button
        return item
    }

    @objc private func toggleSidebar() { shell?.toggleSidebar() }
    @objc private func toggleInspector() { shell?.toggleInspector() }
    @objc private func zoomIn() { shell?.perform(.zoomIn) }
    @objc private func zoomOut() { shell?.perform(.zoomOut) }
    @objc private func bookmark() { shell?.perform(.bookmark) }
    @objc private func changeTheme(_ sender: NSPopUpButton) {
        shell?.perform(.readingTheme(sender.indexOfSelectedItem))
    }
    @objc private func exportOriginal() {
        if shell?.supports(.exportPrimary) == true {
            shell?.perform(.exportPrimary)
        } else if shell?.supports(.exportSelection) == true {
            shell?.perform(.exportSelection)
        } else {
            shell?.perform(.exportSupporting)
        }
    }
}

@MainActor
final class LocalMaxxingRuntimeViewerMenuTarget: NSObject, NSMenuItemValidation {
    static let shared = LocalMaxxingRuntimeViewerMenuTarget()

    private var activeController: LocalMaxxingRuntimeWindowController? {
        NSApp.keyWindow?.windowController as? LocalMaxxingRuntimeWindowController
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        guard let controller = activeController else { return false }
        switch menuItem.action {
        case #selector(find(_:)):
            return controller.viewerSupports(.search)
        case #selector(zoomIn(_:)), #selector(zoomOut(_:)):
            return controller.viewerSupports(.zoom)
        case #selector(toggleSidebar(_:)):
            return controller.viewerSupports(.sidebar)
        case #selector(toggleInspector(_:)):
            return controller.viewerSupports(.inspector)
        case #selector(bookmark(_:)):
            return controller.viewerSupports(.bookmark)
        case #selector(exportOriginal(_:)):
            return controller.viewerSupports(.exportPrimary)
                || controller.viewerSupports(.exportSelection)
                || controller.viewerSupports(.exportSupporting)
        default:
            return true
        }
    }

    @objc func find(_ sender: Any?) { activeController?.focusViewerSearch() }
    @objc func zoomIn(_ sender: Any?) { activeController?.performViewerCommand(.zoomIn) }
    @objc func zoomOut(_ sender: Any?) { activeController?.performViewerCommand(.zoomOut) }
    @objc func toggleSidebar(_ sender: Any?) { activeController?.toggleViewerSidebar() }
    @objc func toggleInspector(_ sender: Any?) { activeController?.toggleViewerInspector() }
    @objc func bookmark(_ sender: Any?) { activeController?.performViewerCommand(.bookmark) }
    @objc func exportOriginal(_ sender: Any?) {
        guard let controller = activeController else { return }
        if controller.viewerSupports(.exportPrimary) {
            controller.performViewerCommand(.exportPrimary)
        } else if controller.viewerSupports(.exportSelection) {
            controller.performViewerCommand(.exportSelection)
        } else {
            controller.performViewerCommand(.exportSupporting)
        }
    }
}

@MainActor
enum LocalMaxxingRuntimeMenu {
    static func install() {
        let main = NSMenu(title: "Main Menu")
        let target = LocalMaxxingRuntimeViewerMenuTarget.shared

        let appRoot = NSMenuItem()
        let app = NSMenu(title: "LocalMaxxing Runtime")
        app.addItem(
            withTitle: "About LocalMaxxing Runtime",
            action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
            keyEquivalent: ""
        )
        app.addItem(.separator())
        app.addItem(
            withTitle: "Quit LocalMaxxing Runtime",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        appRoot.submenu = app
        main.addItem(appRoot)

        let fileRoot = NSMenuItem()
        let file = NSMenu(title: "File")
        let export = NSMenuItem(
            title: "Export Original…",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.exportOriginal(_:)),
            keyEquivalent: "e"
        )
        export.keyEquivalentModifierMask = [.command, .shift]
        export.target = target
        file.addItem(export)
        file.addItem(.separator())
        file.addItem(
            withTitle: "Close",
            action: #selector(NSWindow.performClose(_:)),
            keyEquivalent: "w"
        )
        fileRoot.submenu = file
        main.addItem(fileRoot)

        let findRoot = NSMenuItem()
        let find = NSMenu(title: "Find")
        let findItem = NSMenuItem(
            title: "Find…",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.find(_:)),
            keyEquivalent: "f"
        )
        findItem.target = target
        find.addItem(findItem)
        findRoot.submenu = find
        main.addItem(findRoot)

        let viewRoot = NSMenuItem()
        let view = NSMenu(title: "View")
        addTargetItem(
            to: view,
            title: "Toggle Sidebar",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.toggleSidebar(_:)),
            key: "s",
            modifiers: [.command, .control],
            target: target
        )
        addTargetItem(
            to: view,
            title: "Show Information",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.toggleInspector(_:)),
            key: "i",
            modifiers: [.command, .option],
            target: target
        )
        view.addItem(.separator())
        addTargetItem(
            to: view,
            title: "Zoom In",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.zoomIn(_:)),
            key: "+",
            modifiers: [.command],
            target: target
        )
        addTargetItem(
            to: view,
            title: "Zoom Out",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.zoomOut(_:)),
            key: "-",
            modifiers: [.command],
            target: target
        )
        addTargetItem(
            to: view,
            title: "Add Bookmark",
            action: #selector(LocalMaxxingRuntimeViewerMenuTarget.bookmark(_:)),
            key: "d",
            modifiers: [.command],
            target: target
        )
        viewRoot.submenu = view
        main.addItem(viewRoot)

        NSApp.mainMenu = main
    }

    private static func addTargetItem(
        to menu: NSMenu,
        title: String,
        action: Selector,
        key: String,
        modifiers: NSEvent.ModifierFlags,
        target: AnyObject
    ) {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.keyEquivalentModifierMask = modifiers
        item.target = target
        menu.addItem(item)
    }
}

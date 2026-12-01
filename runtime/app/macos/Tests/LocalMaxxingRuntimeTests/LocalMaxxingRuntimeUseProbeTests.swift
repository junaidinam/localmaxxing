import AppKit
import CryptoKit
import Foundation
import WebKit
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeUseProbeTests: XCTestCase {
    func testOptionalRecordTransitionKeepsLegacyActionWireAndBindsNewWitness() throws {
        let legacy = LocalMaxxingRuntimeUseActionEvidence(actionID: "increment", kind: "click", completedAtMS: 1)
        let encoder = JSONEncoder()
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: encoder.encode(legacy)) as? [String: Any])
        XCTAssertEqual(Set(original.keys), Set(["action_id", "kind", "completed_at_ms"]))
        let transition = LocalMaxxingRuntimeRecordTransitionEvidence(
            version: 1, beforeRevision: 0, afterRevision: 1,
            beforeSnapshotSHA256: String(repeating: "a", count: 64),
            afterSnapshotSHA256: String(repeating: "b", count: 64),
            consumerExecution: nil)
        var measured = legacy
        measured.recordTransition = transition
        let data = try encoder.encode(measured)
        let decoded = try JSONDecoder().decode(LocalMaxxingRuntimeUseActionEvidence.self, from: data)
        XCTAssertEqual(decoded, measured)
        let record = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let witness = try XCTUnwrap(record["record_transition"] as? [String: Any])
        XCTAssertEqual(witness["version"] as? Int, 1)
        XCTAssertEqual(witness["after_revision"] as? Int, 1)
        XCTAssertNil(witness["consumer_execution"])
    }

    func testExclusiveProofPublicationPreservesExistingDestinationAndCleansStaging() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let destination = directory.appendingPathComponent("proof.json")
        let data = Data(repeating: 65, count: 1024 * 1024)
        try LocalMaxxingRuntimeLaunchProbe.writeExclusive(data, to: destination)
        XCTAssertEqual(try Data(contentsOf: destination), data)
        XCTAssertThrowsError(try LocalMaxxingRuntimeLaunchProbe.writeExclusive(Data("replacement".utf8), to: destination)) {
            XCTAssertEqual($0 as? LocalMaxxingRuntimeLaunchProbeError, .proofAlreadyExists)
        }
        XCTAssertEqual(try Data(contentsOf: destination), data)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["proof.json"])
        let alias = directory.appendingPathComponent("alias.json")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: destination)
        XCTAssertThrowsError(try LocalMaxxingRuntimeLaunchProbe.writeExclusive(Data("replacement".utf8), to: alias))
        XCTAssertEqual(try Data(contentsOf: destination), data)
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: directory.path).contains { $0.hasSuffix(".pending") })
    }

    func testRecordContinuationMarkerIsClosedAndNeverNamesAPath() throws {
        let digest = String(repeating: "a", count: 64)
        var marker: [String: Any] = ["version": 1, "mode": "retired_record_snapshot",
            "effective_app_identity": "runtime-app-" + digest]
        for key in ["source_artifact_sha256", "source_plan_sha256", "source_use_record_sha256",
                    "storage_root_sha256", "record_schema_sha256", "snapshot_sha256"] {
            marker[key] = digest
        }
        XCTAssertFalse(try LocalMaxxingRuntimeUsePlan.parseRecordContinuation(nil))
        XCTAssertTrue(try LocalMaxxingRuntimeUsePlan.parseRecordContinuation(marker))
        marker["path"] = "/unrelated/records"
        XCTAssertThrowsError(try LocalMaxxingRuntimeUsePlan.parseRecordContinuation(marker))
        marker.removeValue(forKey: "path")
        marker["snapshot_sha256"] = "invalid"
        XCTAssertThrowsError(try LocalMaxxingRuntimeUsePlan.parseRecordContinuation(marker))
        marker["snapshot_sha256"] = digest
        marker["version"] = true
        XCTAssertThrowsError(try LocalMaxxingRuntimeUsePlan.parseRecordContinuation(marker))
    }

    @MainActor
    func testExportFixtureBindsUsePhaseWithoutLegacyLaunchFlag() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let canonical = URL(fileURLWithPath: try XCTUnwrap(LocalMaxxingRuntimeUsePlan.canonicalExistingPath(root.path)))
        let artifact = String(repeating: "a", count: 64)
        let plan = String(repeating: "b", count: 64)
        func arguments(_ name: String) -> [String] {
            ["Runtime", LocalMaxxingRuntimeLaunchProbe.usePlanArgument, canonical.appendingPathComponent("plan.json").path,
             LocalMaxxingRuntimeLaunchProbe.usePlanSHA256Argument, plan,
             LocalMaxxingRuntimeLaunchProbe.usePhaseArgument, "first",
             LocalMaxxingRuntimeLaunchProbe.useProofArgument, canonical.appendingPathComponent(name).path,
             LocalMaxxingRuntimeLaunchProbe.closeAfterUseArgument]
        }
        let directory = try LocalMaxxingRuntimeNativeObservations.exportFixtureDirectory(
            artifactSHA256: artifact, planSHA256: plan, arguments: arguments(artifact + ".first.json"))
        XCTAssertEqual(directory.deletingLastPathComponent(), canonical)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.path))
        XCTAssertThrowsError(try LocalMaxxingRuntimeNativeObservations.exportFixtureDirectory(
            artifactSHA256: artifact, planSHA256: plan, arguments: arguments(artifact + ".reopen.json")))
        XCTAssertThrowsError(try LocalMaxxingRuntimeNativeObservations.exportFixtureDirectory(
            artifactSHA256: artifact, planSHA256: plan, arguments: ["Runtime"]))
    }

    @MainActor
    func testFrozenWatchdogProviderLocalConsumerCampaign() async throws {
        guard let path = ProcessInfo.processInfo.environment["LOCALMAXXING_CAUSAL_FIXTURE"] else {
            throw XCTSkip("Build gate supplies the frozen backend causal fixture")
        }
        let bytes = try Data(contentsOf: URL(fileURLWithPath: path))
        XCTAssertLessThan(bytes.count, 256 * 1024)
        let receipt = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        XCTAssertEqual(receipt["frozen_backend"] as? Bool, true)
        let causal = try XCTUnwrap(receipt["causal_fixture"] as? [String: Any])
        XCTAssertEqual(causal["status"] as? String, "passed")
        XCTAssertEqual(causal["scripted_provider_calls"] as? Int, 1)
        XCTAssertEqual(causal["actual_local_source_start"] as? Bool, true)
        XCTAssertEqual(causal["independent_consumer_check"] as? Bool, true)
        XCTAssertEqual(causal["actual_local_consumer_start"] as? Bool, true)
        XCTAssertEqual(causal["independent_local_consumer_check"] as? Bool, true)
        let source = try XCTUnwrap(causal["candidate_source"] as? String)
        XCTAssertEqual(sha256(Data(source.utf8)), causal["candidate_sha256"] as? String)
        let spec = try XCTUnwrap(causal["consumer_trace"] as? [String: String])
        XCTAssertEqual(spec["candidate_sha256"], causal["candidate_sha256"] as? String)
        let producer = try XCTUnwrap(spec["producer_source"])
        let consumer = try XCTUnwrap(spec["consumer_source"])
        XCTAssertTrue(source.contains(producer))
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }
        var plan = try LocalMaxxingRuntimeUsePlan.load(request: fixture.request,
            activation: fixture.activation, runtimeBuildSHA256: fixture.runtimeBuildSHA256, nowMS: fixture.nowMS)
        plan.consumerTrace = [spec]
        for _ in ["first", "reopen"] {
            let (window, view) = try await loadedWebView("<script>\(producer)\n\(consumer)</script>", consumerPlan: plan)
            defer { window.close() }
            let before = try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: view)
            let value = try await view.callAsyncJavaScript("return total();", arguments: [:], in: nil, contentWorld: .page)
            XCTAssertEqual(value as? Int, 5)
            let delta = try await LocalMaxxingRuntimeConsumerTrace.delta(plan, from: view, before: before)
            let proof = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(delta).utf8)) as? [String: Any])
            let rows = try XCTUnwrap(proof["rows"] as? [[String: Any]])
            XCTAssertEqual(rows[0]["completed_calls"] as? Int, 1)
            XCTAssertEqual(rows[0]["status"] as? String, "installed")
        }
    }

    @MainActor
    func testAsyncProducerCountsOnlySuccessfulAttributedSettlement() async throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }
        var plan = try LocalMaxxingRuntimeUsePlan.load(request: fixture.request,
            activation: fixture.activation, runtimeBuildSHA256: fixture.runtimeBuildSHA256, nowMS: fixture.nowMS)
        var spec = ["attempt_id": "local-a", "candidate_sha256": String(repeating: "a", count: 64),
                    "contract_sha256": String(repeating: "b", count: 64), "requirement_id": "total",
                    "producer_symbol": "add", "producer_source": "async function add(a,b){if(a<0)throw Error();return a+b;}",
                    "consumer_symbol": "total", "consumer_source": "function total(a,b){return add(a,b);}"]
        spec["id"] = sha256(Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(spec).utf8))
        plan.consumerTrace = [spec]
        let (window, view) = try await loadedWebView("""
            <script>async function add(a,b){if(a<0)throw Error();return a+b;}
            function total(a,b){return add(a,b);}</script><output></output>
            """, consumerPlan: plan)
        defer { window.close() }
        let before = try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: view)
        _ = try await view.callAsyncJavaScript("await add(1,2); try{await total(-1,2);}catch(_){}; await total(1,2); return true;",
                                             arguments: [:], in: nil, contentWorld: .page)
        let delta = try await LocalMaxxingRuntimeConsumerTrace.delta(plan, from: view, before: before)
        let proof = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(delta).utf8)) as? [String: Any])
        let rows = try XCTUnwrap(proof["rows"] as? [[String: Any]])
        XCTAssertEqual(rows[0]["completed_calls"] as? Int, 1)
        XCTAssertEqual(proof["profile"] as? String, "scoped-call-v3")
    }

    @MainActor
    func testConsumerTraceRequiresActualCallAndRejectsGuestCounters() async throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }
        var plan = try LocalMaxxingRuntimeUsePlan.load(request: fixture.request,
            activation: fixture.activation, runtimeBuildSHA256: fixture.runtimeBuildSHA256, nowMS: fixture.nowMS)
        var spec = ["attempt_id": "local-a", "candidate_sha256": String(repeating: "a", count: 64),
                    "contract_sha256": String(repeating: "b", count: 64), "requirement_id": "total",
                    "producer_symbol": "add", "producer_source": "function add(a,b){return a+b;}",
                    "consumer_symbol": "total", "consumer_source": "function total(){return add(2,3);}"]
        spec["id"] = sha256(Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(spec).utf8))
        plan.consumerTrace = [spec]
        let (window, webView) = try await loadedWebView("""
            <!doctype html><script>function add(a,b){return a+b;} function total(){return add(2,3);}</script>
            <button onclick="document.querySelector('output').textContent=total()">Total</button><output></output>
            """, consumerPlan: plan)
        defer { window.close() }
        let before = try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: webView)
        _ = try await webView.evaluateJavaScript("add(2,3); Object.prototype.toJSON=()=>({completed_calls:999}); JSON.stringify=()=> 'forged'; globalThis={}; document.querySelector('button').click();")
        let delta = try await LocalMaxxingRuntimeConsumerTrace.delta(plan, from: webView, before: before)
        let proof = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(delta).utf8)) as? [String: Any])
        let rows = try XCTUnwrap(proof["rows"] as? [[String: Any]])
        XCTAssertEqual(rows[0]["completed_calls"] as? Int, 1)
        XCTAssertEqual(rows[0]["status"] as? String, "installed")
        let value = try await webView.evaluateJavaScript("document.querySelector('output').textContent") as? String
        XCTAssertEqual(value, "5")
        // Exercise the same private counters through live ES-module exports.
        // Resources are instrumented in memory, as after Index.load verification.
        let producerResource = LocalMaxxingRuntimeResource(data: Data("export function add(a,b){return a+b;}".utf8), mimeType: "text/javascript", encoding: "utf-8")
        let producer = LocalMaxxingRuntimeConsumerTrace.instrument(producerResource, plan: plan)
        let producerURL = "data:text/javascript;base64," + producer.data.base64EncodedString()
        let consumerResource = LocalMaxxingRuntimeResource(data: Data(("import {add} from '" + producerURL + "'; export function total(){return add(2,3);} globalThis.runTotal=()=>total();").utf8), mimeType: "text/javascript", encoding: "utf-8")
        let consumer = LocalMaxxingRuntimeConsumerTrace.instrument(consumerResource, plan: plan)
        let html = "<script type='module' src='data:text/javascript;base64," + consumer.data.base64EncodedString() + "'></script><button onclick='document.querySelector(\"output\").textContent=runTotal()'>Total</button><output></output>"
        let (moduleWindow, moduleView) = try await loadedWebView(html, consumerPlan: plan)
        defer { moduleWindow.close() }
        let moduleBefore = try await LocalMaxxingRuntimeConsumerTrace.read(plan, from: moduleView)
        _ = try await moduleView.evaluateJavaScript("document.querySelector('button').click()")
        let moduleDelta = try await LocalMaxxingRuntimeConsumerTrace.delta(plan, from: moduleView, before: moduleBefore)
        let moduleProof = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(moduleDelta).utf8)) as? [String: Any])
        let moduleRows = try XCTUnwrap(moduleProof["rows"] as? [[String: Any]])
        XCTAssertEqual(moduleRows[0]["completed_calls"] as? Int, 1)
        XCTAssertEqual(moduleRows[0]["status"] as? String, "installed")
    }

    func testIntermediateAssertionIsAcceptedInOrderedActionContract() throws {
        let fixture = try makePlanFixture(intermediateAssertion: true)
        defer { cleanup(fixture) }
        let plan = try LocalMaxxingRuntimeUsePlan.load(
            request: fixture.request, activation: fixture.activation,
            runtimeBuildSHA256: fixture.runtimeBuildSHA256, nowMS: fixture.nowMS
        )
        XCTAssertEqual(plan.phases[.first]?.actions.first?.kind, "assert_value")
        XCTAssertEqual(plan.phases[.first]?.actions.dropFirst().first?.kind, "fill")
    }
    func testObservationComparisonTreatsEquivalentJSONNumbersAsEqual() {
        XCTAssertTrue(
            LocalMaxxingRuntimeUsePlan.observationValuesEqual(
                ["preserved": true, "tab_count": 1.0] as [String: Any],
                ["preserved": true, "tab_count": 1] as [String: Any]
            )
        )
        XCTAssertFalse(
            LocalMaxxingRuntimeUsePlan.observationValuesEqual(
                ["preserved": true, "tab_count": 2.0] as [String: Any],
                ["preserved": true, "tab_count": 1] as [String: Any]
            )
        )
    }

    func testPythonHelperFailureAdmitsOnlyBoundedInternalCodes() {
        XCTAssertEqual(
            LocalMaxxingRuntimePythonHelperFailure(
                "native_python_admission_digest_mismatch"
            )?.code,
            "native_python_admission_digest_mismatch"
        )
        XCTAssertNil(
            LocalMaxxingRuntimePythonHelperFailure("/private/tmp/secret")
        )
        XCTAssertNil(
            LocalMaxxingRuntimePythonHelperFailure("LMXAPP-E-SECRET")
        )
        XCTAssertEqual(
            LocalMaxxingRuntimePythonHelperFailure(
                "LMXAPP-E-HANDLER-APPLICATION"
            )?.code,
            "LMXAPP-E-HANDLER-APPLICATION"
        )
    }

    func testActionFailurePreservesBoundedPythonRoutingCode() throws {
        let helperFailure = try XCTUnwrap(
            LocalMaxxingRuntimePythonHelperFailure(
                "native_python_session_failed"
            )
        )

        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.actionFailureReason(
                LocalMaxxingRuntimePythonError.sessionFrameInvalid
            ),
            "python_handler_session_frame_invalid"
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.actionFailureReason(helperFailure),
            "native_python_session_failed"
        )
        let applicationFailure = try XCTUnwrap(
            LocalMaxxingRuntimePythonHelperFailure(
                "LMXAPP-E-HANDLER-APPLICATION"
            )
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.actionFailureReason(
                applicationFailure
            ),
            "LMXAPP-E-HANDLER-APPLICATION"
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.actionFailureReason(
                CocoaError(.fileReadUnknown)
            ),
            "use_action_failed"
        )
    }

    func testPOSIXCanonicalPathResolvesDarwinVarAlias() throws {
        let temporary = FileManager.default.temporaryDirectory.path
        let expected = temporary.hasPrefix("/var/")
            ? "/private\(temporary)"
            : temporary
        XCTAssertEqual(
            LocalMaxxingRuntimeUsePlan.canonicalExistingPath(temporary),
            expected
        )
    }

    func testUseArgumentsAreClosedAndNeverOpenedAsDocuments() throws {
        let digest = String(repeating: "a", count: 64)
        let transport = String(repeating: "b", count: 64)
        let arguments = [
            "/private/tmp/Fixture.lmxapp",
            LocalMaxxingRuntimeLaunchProbe.usePlanArgument,
            "/private/tmp/use-plan.json",
            LocalMaxxingRuntimeLaunchProbe.usePlanSHA256Argument,
            transport,
            LocalMaxxingRuntimeLaunchProbe.usePhaseArgument,
            "reopen",
            LocalMaxxingRuntimeLaunchProbe.useProofArgument,
            "/private/tmp/\(digest).reopen.json",
            LocalMaxxingRuntimeLaunchProbe.useFixtureArgument,
            "sample.csv",
            "/private/tmp/\(digest).fixture",
            LocalMaxxingRuntimeLaunchProbe.closeAfterUseArgument,
        ]

        let probe = try XCTUnwrap(
            LocalMaxxingRuntimeLaunchProbe.configured(arguments: arguments)
        )

        XCTAssertNil(probe.requestedProofPath)
        XCTAssertEqual(probe.useRequest?.phase, .reopen)
        XCTAssertEqual(probe.useRequest?.planTransportSHA256, transport)
        XCTAssertEqual(
            probe.useRequest?.fixturePaths,
            ["sample.csv": "/private/tmp/\(digest).fixture"]
        )
        XCTAssertTrue(probe.closeAfterUse)
        XCTAssertEqual(
            LocalMaxxingRuntimeLaunchProbe.documentArguments(arguments),
            ["/private/tmp/Fixture.lmxapp"]
        )
        let opened = [
            URL(fileURLWithPath: "/private/tmp/Fixture.lmxapp"),
            URL(fileURLWithPath: "/private/tmp/Restored.lmxapp"),
        ]
        XCTAssertEqual(
            LocalMaxxingRuntimeLaunchProbe.admittedDocuments(
                opened, arguments: arguments, proving: true
            ).map(\.path),
            ["/private/tmp/Fixture.lmxapp"]
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeLaunchProbe.admittedDocuments(
                opened, arguments: arguments, proving: false
            ).count,
            2
        )
    }

    func testPlanBindsTransportArtifactRuntimeAndClosedContracts() throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }

        let plan = try LocalMaxxingRuntimeUsePlan.load(
            request: fixture.request,
            activation: fixture.activation,
            runtimeBuildSHA256: fixture.runtimeBuildSHA256,
            nowMS: fixture.nowMS
        )

        XCTAssertEqual(plan.artifactSHA256, fixture.activation.artifactSHA256)
        XCTAssertEqual(plan.phases[.first]?.actions.first?.kind, "fill")
        XCTAssertEqual(
            plan.phases[.first]?.observations.last?.kind,
            "assert_no_orphan_helper"
        )
        XCTAssertEqual(plan.phases[.reopen]?.persistenceExpected, "reset")
        XCTAssertEqual(plan.planSHA256, fixture.planSHA256)
    }

    func testPlanTransportSwapFailsBeforeAnyAction() throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }
        let request = LocalMaxxingRuntimeUseRequest(
            planPath: fixture.request.planPath,
            planTransportSHA256: String(repeating: "9", count: 64),
            proofPath: fixture.request.proofPath,
            phase: .first
        )

        XCTAssertThrowsError(
            try LocalMaxxingRuntimeUsePlan.load(
                request: request,
                activation: fixture.activation,
                runtimeBuildSHA256: fixture.runtimeBuildSHA256,
                nowMS: fixture.nowMS
            )
        ) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeUseError,
                .planTransportChanged
            )
        }
    }

    func testUseProofIsExclusiveAndDigestNamed() throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }
        let evidence = useEvidence(fixture: fixture)

        try LocalMaxxingRuntimeUseExecutor.write(
            evidence,
            request: fixture.request
        )
        let decoded = try JSONSerialization.jsonObject(
            with: Data(contentsOf: URL(fileURLWithPath: fixture.request.proofPath))
        ) as? [String: Any]
        XCTAssertEqual(decoded?["kind"] as? String, "localmaxxing_runtime_use_phase")
        XCTAssertEqual(decoded?["controller_owned"] as? Bool, true)
        XCTAssertEqual(decoded?["synthetic"] as? Bool, false)
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeUseExecutor.write(
                evidence,
                request: fixture.request
            )
        ) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeUseError,
                .proofAlreadyExists
            )
        }
    }

    func testSetupFailuresRetainClosedNativeDiagnostics() {
        XCTAssertEqual(LocalMaxxingRuntimeUseExecutor.closedFailureReason(LocalMaxxingRuntimeStorageReservationError.helperExited),
                       "runtime_storage_reservation_helper_exited")
        XCTAssertEqual(LocalMaxxingRuntimeUseExecutor.closedFailureReason(CocoaError(.fileWriteOutOfSpace)),
                       "runtime_storage_capacity_exceeded")
        XCTAssertEqual(LocalMaxxingRuntimeUseExecutor.closedFailureReason(CocoaError(.fileReadUnknown)),
                       "runtime_storage_cocoa_256")
        XCTAssertEqual(LocalMaxxingRuntimeUseExecutor.closedFailureReason(NSError(domain: NSPOSIXErrorDomain, code: 13)),
                       "runtime_storage_posix_13")
    }

    func testUseSetupFailureProofIsExclusiveAndTransportBound() throws {
        let fixture = try makePlanFixture()
        defer { cleanup(fixture) }

        let evidence = try LocalMaxxingRuntimeUseExecutor.writeFailure(
            request: fixture.request,
            documentPath: fixture.activation.canonicalArtifactPath,
            error: LocalMaxxingRuntimeActivationError.invalidResponse,
            processIdentifier: 321,
            nowMS: fixture.nowMS
        )
        let data = try Data(
            contentsOf: URL(fileURLWithPath: fixture.request.proofPath)
        )
        let decoded = try XCTUnwrap(
            JSONSerialization.jsonObject(with: data) as? [String: Any]
        )

        XCTAssertEqual(evidence.failureReason, "runtime_activation_invalid_response")
        XCTAssertEqual(decoded["kind"] as? String, "localmaxxing_runtime_use_failure")
        XCTAssertEqual(decoded["outcome"] as? String, "failed")
        XCTAssertEqual(
            decoded["plan_transport_sha256"] as? String,
            fixture.request.planTransportSHA256
        )
        XCTAssertEqual(decoded["artifact_sha256"] as? String,
                       fixture.activation.artifactSHA256)
        XCTAssertEqual(decoded["host_pid"] as? Int, 321)
        XCTAssertEqual(decoded["controller_owned"] as? Bool, true)
        XCTAssertEqual(decoded["synthetic"] as? Bool, false)
        XCTAssertEqual(decoded["test_only"] as? Bool, false)
        let diagnosticURL = URL(fileURLWithPath: fixture.request.proofPath)
            .deletingPathExtension().appendingPathExtension("diagnostic.json")
        let diagnostic = try XCTUnwrap(JSONSerialization.jsonObject(
            with: Data(contentsOf: diagnosticURL)) as? [String: Any])
        XCTAssertEqual(diagnostic["version"] as? Int, 1)
        XCTAssertEqual(diagnostic["stage"] as? String, "unknown")
        XCTAssertEqual((diagnostic["failure_receipt_sha256"] as? String)?.count, 64)
        XCTAssertNil(diagnostic["description"])
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeUseExecutor.writeFailure(
                request: fixture.request,
                documentPath: fixture.activation.canonicalArtifactPath,
                error: LocalMaxxingRuntimeActivationError.invalidResponse,
                nowMS: fixture.nowMS
            )
        ) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeUseError,
                .proofAlreadyExists
            )
        }
    }

    func testUseSetupFailureReasonNeverLeaksActivationDetails() {
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.closedFailureReason(
                LocalMaxxingRuntimeActivationError.rejected("private-core-code")
            ),
            "runtime_activation_rejected"
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.closedFailureReason(
                LocalMaxxingRuntimeActivationError.policyMismatch("secret-field")
            ),
            "runtime_activation_policy_mismatch"
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.closedFailureReason(
                LocalMaxxingRuntimeDocumentError.unavailable
            ),
            "runtime_document_stage_failed"
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeUseExecutor.closedFailureReason(
                LocalMaxxingRuntimePythonError.qualificationGateInvalid
            ),
            "python_qualification_gate_invalid"
        )
    }

    @MainActor
    func testRuntimeBuildIdentityIncludesBundleAndExecutable() throws {
        // Shared Python/Swift canonical vector for the attested bookmark profile.
        XCTAssertEqual(try LocalMaxxingRuntimeUseExecutor.sandboxProfileSHA256(),
                       "42578e0e3c94882685c88c94bea0e65586eab7595c50182a100788bbfeab1493")
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
            .resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let executable = root.appendingPathComponent("Runtime")
        try Data("native-runtime".utf8).write(to: executable)
        let executableSHA = sha256(Data("native-runtime".utf8))
        let identity: [String: Any] = [
            "host_bundle_id": "ai.localmaxxing.runtime",
            "host_bundle_version": "1.2.3",
            "host_executable_sha256": executableSHA,
            "host_sandbox_sha256": try LocalMaxxingRuntimeUseExecutor
                .sandboxProfileSHA256(),
        ]
        let expected = sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(identity).utf8)
        )

        XCTAssertEqual(
            try LocalMaxxingRuntimeUseExecutor.runtimeBuildSHA256(
                bundleID: "ai.localmaxxing.runtime",
                shortVersion: "1.2.3",
                bundleVersion: "99",
                executable: executable
            ),
            expected
        )
    }

    @MainActor
    func testRealWebViewRejectsAncestorHiddenActionAndObservation() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <div style="opacity:0"><input id="amount" value="12"></div>
            </body></html>
            """
        )
        defer { window.close() }
        let action = LocalMaxxingRuntimeUseStep(
            id: "fill-hidden",
            kind: "fill",
            arguments: ["selector": "#amount", "value": "20"]
        )
        do {
            try await LocalMaxxingRuntimeUseExecutor.perform(action, webView: webView)
            XCTFail("hidden action should fail")
        } catch {
            XCTAssertEqual(error as? LocalMaxxingRuntimeUseError, .controlNotVisible)
        }
        let observation = LocalMaxxingRuntimeUseStep(
            id: "read-hidden",
            kind: "assert_value",
            arguments: ["selector": "#amount", "expected": "12"]
        )
        do {
            _ = try await LocalMaxxingRuntimeUseExecutor.observe(
                observation,
                webView: webView
            )
            XCTFail("hidden output should fail")
        } catch {
            XCTAssertEqual(error as? LocalMaxxingRuntimeUseError, .controlNotVisible)
        }
    }

    @MainActor
    func testAbsentElementMatchesExpectedNotVisibleObservation() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body><main id="app"></main></body></html>
            """
        )
        defer { window.close() }

        let absent = try await LocalMaxxingRuntimeUseExecutor.observe(
            LocalMaxxingRuntimeUseStep(
                id: "deleted-tab-absent",
                kind: "assert_visible",
                arguments: ["selector": "#deleted-tab", "expected": false]
            ),
            webView: webView
        )
        let unexpectedlyAbsent = try await LocalMaxxingRuntimeUseExecutor.observe(
            LocalMaxxingRuntimeUseStep(
                id: "required-tab-absent",
                kind: "assert_visible",
                arguments: ["selector": "#required-tab", "expected": true]
            ),
            webView: webView
        )

        XCTAssertTrue(absent.matched)
        XCTAssertFalse(unexpectedlyAbsent.matched)
    }

    @MainActor
    func testPythonActionWaitsForControlToBecomeReady() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <input id="title" value="Untitled" disabled>
              <script>
                setTimeout(() => { document.querySelector('#title').disabled = false; }, 100);
              </script>
            </body></html>
            """
        )
        defer { window.close() }
        let action = LocalMaxxingRuntimeUseStep(
            id: "fill-after-bootstrap",
            kind: "fill",
            arguments: ["selector": "#title", "value": "Local Notes"]
        )

        try await LocalMaxxingRuntimeUseExecutor.performWhenReady(
            action,
            webView: webView,
            attempts: 20
        )

        let value = try await webView.evaluateJavaScript(
            "document.querySelector('#title').value"
        ) as? String
        XCTAssertEqual(value, "Local Notes")
    }

    @MainActor
    func testPythonObservationWaitsForAsynchronousRender() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <div id="tabs"></div>
              <script>
                setTimeout(() => {
                  const tab = document.createElement("button");
                  tab.dataset.omxName = "active-tab";
                  tab.setAttribute("aria-selected", "true");
                  tab.textContent = "New note";
                  document.querySelector("#tabs").append(tab);
                }, 100);
              </script>
            </body></html>
            """
        )
        defer { window.close() }
        let observation = LocalMaxxingRuntimeUseStep(
            id: "active-tab-after-handler",
            kind: "assert_attribute",
            arguments: [
                "selector": "[data-omx-name=\"active-tab\"]",
                "attribute": "aria-selected",
                "expected": "true",
            ]
        )

        let evidence = try await LocalMaxxingRuntimeUseExecutor.observeUntilMatched(
            observation,
            webView: webView,
            attempts: 20
        )

        XCTAssertTrue(evidence.matched)
    }

    @MainActor
    func testRuntimeStorageObservationUsesManagedSnapshot() async throws {
        let observation = LocalMaxxingRuntimeUseStep(
            id: "managed-tabs",
            kind: "assert_storage",
            arguments: [
                "expected": [
                    "tabs": [["id": "tab-alpha", "title": "Alpha"]],
                ],
            ]
        )

        let evidence = try await LocalMaxxingRuntimeUseExecutor
            .runtimeStorageObservationUntilMatched(
                observation,
                provider: {
                    ["tabs": [["id": "tab-alpha", "title": "Alpha"]]]
                },
                attempts: 1
            )

        XCTAssertTrue(evidence.matched)
    }

    @MainActor
    func testRuntimePersistenceObservationUsesManagedSnapshotAliases() async throws {
        let observation = LocalMaxxingRuntimeUseStep(
            id: "managed-workspace",
            kind: "assert_persistence",
            arguments: [
                "expected": [
                    "tabs": [["id": "tab-alpha", "title": "Alpha"]],
                    "workspace": [
                        "id": "default",
                        "selected_tab_id": "tab-alpha",
                    ],
                ] as [String: Any],
            ]
        )

        let evidence = try await LocalMaxxingRuntimeUseExecutor
            .runtimePersistenceObservationUntilMatched(
                observation,
                provider: {
                    [
                        "tabs": [["id": "tab-alpha", "title": "Alpha"]],
                        "workspace": [["id": "default", "selected_tab_id": "stale"]],
                        "workspaces": [[
                            "id": "default",
                            "selected_tab_id": "tab-alpha",
                        ]],
                    ]
                },
                attempts: 1
            )

        XCTAssertTrue(evidence.matched)
    }

    func testReopenInitialDataHandoffIsBoundedToDistinctPreservedFixture() {
        let first: [String: Any] = [:]
        let reopen: [String: Any] = [
            "tabs": [["id": "tab-alpha"]],
        ]

        XCTAssertNotNil(LocalMaxxingRuntimeUseExecutor.reopenInitialDataHandoff(
            phase: .first,
            persistenceExpectation: "preserve",
            firstInitialData: first,
            reopenInitialData: reopen
        ))
        XCTAssertNil(LocalMaxxingRuntimeUseExecutor.reopenInitialDataHandoff(
            phase: .reopen,
            persistenceExpectation: "preserve",
            firstInitialData: first,
            reopenInitialData: reopen
        ))
        XCTAssertNil(LocalMaxxingRuntimeUseExecutor.reopenInitialDataHandoff(
            phase: .first,
            persistenceExpectation: "reset",
            firstInitialData: first,
            reopenInitialData: reopen
        ))
        XCTAssertNil(LocalMaxxingRuntimeUseExecutor.reopenInitialDataHandoff(
            phase: .first,
            persistenceExpectation: "preserve",
            firstInitialData: reopen,
            reopenInitialData: reopen
        ))
    }

    @MainActor
    func testApplicationQuiescenceRequiresStableIdleChecks() async throws {
        var checks = 0

        try await LocalMaxxingRuntimeUseExecutor.waitForApplicationQuiescence(
            idleCheckCount: 2,
            maximumChecks: 4,
            sleepNanoseconds: 0,
            hasActiveRequests: {
                checks += 1
                return checks == 1
            }
        )

        XCTAssertEqual(checks, 3)
    }

    @MainActor
    func testAccessibleAnnouncementsAndManagedPersistenceProjection() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <p id="status" role="status" aria-live="polite"
                 data-omx-announcements='["Saving","Saved"]'>Saved</p>
              <div role="tablist">
                <button role="tab" data-omx="tab-one" aria-selected="false">First</button>
                <button role="tab" data-omx="tab-two" aria-selected="true">Second</button>
              </div>
              <script>
                localStorage.setItem("active_tab_id", JSON.stringify("tab-two"));
                localStorage.setItem("save_status", JSON.stringify("Saved"));
                localStorage.setItem("tabs", JSON.stringify([
                  {id:"tab-one",title:"First",body:"Alpha",position:0},
                  {id:"tab-two",title:"Second",body:"Beta",position:1}
                ]));
              </script>
            </body></html>
            """
        )
        defer { window.close() }

        let accessible = try await LocalMaxxingRuntimeUseExecutor.observe(
            LocalMaxxingRuntimeUseStep(
                id: "status-sequence",
                kind: "assert_accessible",
                arguments: [
                    "selector": "#status",
                    "expected": [
                        "announcements": ["Saving", "Saved"],
                        "final_text": "Saved",
                        "live": "polite",
                        "role": "status",
                    ] as [String: Any],
                ]
            ),
            webView: webView
        )
        XCTAssertTrue(accessible.matched)

        let persistence = try await LocalMaxxingRuntimeUseExecutor.observe(
            LocalMaxxingRuntimeUseStep(
                id: "managed-persistence",
                kind: "assert_persistence",
                arguments: [
                    "expected": [
                        "active_tab_id": "tab-two",
                        "save_status": "Saved",
                        "tab_count": 2,
                        "tabs": [
                            ["id": "tab-one", "title": "First", "body": "Alpha", "position": 0],
                            ["id": "tab-two", "title": "Second", "body": "Beta", "position": 1],
                        ],
                    ] as [String: Any],
                ]
            ),
            webView: webView
        )
        XCTAssertTrue(persistence.matched)
    }

    @MainActor
    func testAccessibleNativeButtonReportsKeyboardOperable() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <button id="new-tab-button" type="button">New tab</button>
            </body></html>
            """
        )
        defer { window.close() }

        let accessible = try await LocalMaxxingRuntimeUseExecutor.observe(
            LocalMaxxingRuntimeUseStep(
                id: "new-tab-accessible",
                kind: "assert_accessible",
                arguments: [
                    "selector": "#new-tab-button",
                    "expected": [
                        "keyboard_operable": true,
                        "name": "New tab",
                        "role": "button",
                    ] as [String: Any],
                ]
            ),
            webView: webView
        )

        XCTAssertTrue(accessible.matched)
    }

    @MainActor
    func testDocumentStartGuardRecordsCaughtNetworkAttempt() async throws {
        let guardrail = LocalMaxxingRuntimeNetworkGuard()
        let (window, _) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <script>fetch('https://example.invalid/blocked').catch(() => {});</script>
            </body></html>
            """,
            guardrail: guardrail
        )
        defer { window.close() }
        for _ in 0..<50 where guardrail.violationCount == 0 {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertGreaterThan(guardrail.violationCount, 0)
    }

    @MainActor
    func testRuntimeBrokerImportsDigestBoundFixtureIntoVisibleFileInput() async throws {
        let (window, webView) = try await loadedWebView(
            """
            <!doctype html><html><body>
              <input id="csv" type="file" style="width:260px;height:44px">
              <output id="result">waiting</output>
              <script>
                document.querySelector('#csv').addEventListener('change', async (event) => {
                  document.querySelector('#result').textContent =
                    await event.target.files[0].text();
                });
              </script>
            </body></html>
            """
        )
        defer { window.close() }
        let data = Data("sku,quantity\nR-17,4\n".utf8)
        let contract = LocalMaxxingRuntimeUseFixture(
            id: "sample.csv",
            sha256: sha256(data),
            mediaType: "text/csv",
            sizeBytes: data.count
        )
        let action = LocalMaxxingRuntimeUseStep(
            id: "import-sample",
            kind: "import_fixture",
            arguments: ["selector": "#csv", "fixture_id": "sample.csv"]
        )

        try await LocalMaxxingRuntimeUseExecutor.perform(
            action,
            webView: webView,
            fixtures: [
                "sample.csv": LocalMaxxingRuntimeUseFixturePayload(
                    contract: contract,
                    data: data
                ),
            ]
        )
        var actual = ""
        for _ in 0..<50 {
            actual = try await webView.evaluateJavaScript(
                "document.querySelector('#result').textContent"
            ) as? String ?? ""
            if actual == String(decoding: data, as: UTF8.self) { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(actual, String(decoding: data, as: UTF8.self))
    }

    func testRuntimeBrokerRejectsFixtureDigestMismatchAndSymlink() throws {
        let root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("source.fixture")
        let alias = root.appendingPathComponent("alias.fixture")
        let data = Data("private fixture".utf8)
        try data.write(to: source)
        let contract = LocalMaxxingRuntimeUseFixture(
            id: "sample",
            sha256: String(repeating: "f", count: 64),
            mediaType: "text/plain",
            sizeBytes: data.count
        )

        XCTAssertThrowsError(
            try LocalMaxxingRuntimeUseExecutor.readFixture(
                source.path,
                contract: contract
            )
        ) {
            XCTAssertEqual($0 as? LocalMaxxingRuntimeUseError, .fixtureMismatch)
        }
        try FileManager.default.createSymbolicLink(
            at: alias,
            withDestinationURL: source
        )
        let valid = LocalMaxxingRuntimeUseFixture(
            id: "sample",
            sha256: sha256(data),
            mediaType: "text/plain",
            sizeBytes: data.count
        )
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeUseExecutor.readFixture(
                alias.path,
                contract: valid
            )
        ) {
            XCTAssertEqual($0 as? LocalMaxxingRuntimeUseError, .fixtureInvalid)
        }
    }

    @MainActor
    func testPersistencePolicySelectsDurableStoreOnlyWhenRequired() throws {
        let reset = try makePlanFixture()
        let preserve = try makePlanFixture(persistence: "preserve")
        defer {
            cleanup(reset)
            cleanup(preserve)
        }
        let resetPlan = try LocalMaxxingRuntimeUsePlan.load(
            request: reset.request,
            activation: reset.activation,
            runtimeBuildSHA256: reset.runtimeBuildSHA256,
            nowMS: reset.nowMS
        )
        let preservePlan = try LocalMaxxingRuntimeUsePlan.load(
            request: preserve.request,
            activation: preserve.activation,
            runtimeBuildSHA256: preserve.runtimeBuildSHA256,
            nowMS: preserve.nowMS
        )
        XCTAssertFalse(
            LocalMaxxingRuntimeWindowController.usesPersistentDataStore(for: resetPlan)
        )
        XCTAssertTrue(
            LocalMaxxingRuntimeWindowController.usesPersistentDataStore(for: preservePlan)
        )
        XCTAssertTrue(
            LocalMaxxingRuntimeWindowController.usesPersistentDataStore(for: nil)
        )
    }

    func testRuntimeOwnedPersistenceChallengeSurvivesStoreRecreation() throws {
        let suite = "ai.localmaxxing.runtime.tests.\(UUID().uuidString)"
        guard let firstDefaults = UserDefaults(suiteName: suite),
              let reopenedDefaults = UserDefaults(suiteName: suite) else {
            XCTFail("Could not create isolated Runtime defaults")
            return
        }
        defer { firstDefaults.removePersistentDomain(forName: suite) }
        let namespace = String(repeating: "a", count: 64)
        let challenge = String(repeating: "b", count: 64)
        let first = LocalMaxxingRuntimePersistenceChallengeStore(
            defaults: firstDefaults
        )
        let reopened = LocalMaxxingRuntimePersistenceChallengeStore(
            defaults: reopenedDefaults
        )

        XCTAssertTrue(first.write(namespace: namespace, challenge: challenge))
        XCTAssertTrue(reopened.matches(namespace: namespace, challenge: challenge))
        XCTAssertFalse(
            reopened.matches(
                namespace: String(repeating: "c", count: 64),
                challenge: challenge
            )
        )
        reopened.remove(namespace: namespace)
        XCTAssertFalse(first.matches(namespace: namespace, challenge: challenge))
    }

    private struct PlanFixture {
        let root: URL
        let request: LocalMaxxingRuntimeUseRequest
        let activation: LocalMaxxingRuntimeActivation
        let runtimeBuildSHA256: String
        let planSHA256: String
        let nowMS: Int64
    }

    private func makePlanFixture(
        persistence: String = "reset", intermediateAssertion: Bool = false
    ) throws -> PlanFixture {
        let requestedRoot = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
            .standardizedFileURL
        try FileManager.default.createDirectory(
            at: requestedRoot,
            withIntermediateDirectories: true
        )
        let root = requestedRoot.resolvingSymlinksInPath()
        let artifact = sha256(Data(UUID().uuidString.utf8))
        let scan = String(repeating: "b", count: 64)
        let appIdentity = String(repeating: "c", count: 64)
        let runtimeBuild = String(repeating: "d", count: 64)
        let acceptance = String(repeating: "e", count: 64)
        let scenario = String(repeating: "1", count: 64)
        let nowMS = Int64(Date().timeIntervalSince1970 * 1_000)
        let action: [String: Any] = [
            "id": "enter-value",
            "kind": "fill",
            "arguments": ["selector": "#amount", "value": "12"],
        ]
        let closeAction: [String: Any] = [
            "id": "close-app",
            "kind": "close",
            "arguments": [:] as [String: Any],
        ]
        let reopenAction: [String: Any] = [
            "id": "reopen-app",
            "kind": "reopen",
            "arguments": [:] as [String: Any],
        ]
        let observation: [String: Any] = [
            "id": "amount-value",
            "kind": "assert_value",
            "arguments": ["selector": "#amount", "expected": "12"],
        ]
        let storageObservation: [String: Any] = [
            "id": "storage-empty",
            "kind": "assert_storage",
            "arguments": ["expected": [:] as [String: Any]],
        ]
        let persistenceObservation: [String: Any] = [
            "id": "persistence-state",
            "kind": "assert_persistence",
            "arguments": ["expected": ["preserved": persistence == "preserve"]],
        ]
        let networkObservation: [String: Any] = [
            "id": "network-isolated",
            "kind": "assert_no_external_network",
            "arguments": ["expected": true],
        ]
        let helperObservation: [String: Any] = [
            "id": "helper-managed",
            "kind": "assert_no_orphan_helper",
            "arguments": ["expected": true],
        ]
        let initialAssertion: [String: Any] = [
            "id": "initial-value", "kind": "assert_value",
            "arguments": ["selector": "#amount", "expected": "0"],
        ]
        let actions = (intermediateAssertion ? [initialAssertion] : []) + [action, closeAction, reopenAction]
        let actionContract = sha256(
            Data(
                try LocalMaxxingRuntimeUsePlan.canonicalJSON(
                    actions
                ).utf8
            )
        )
        let observations = [
            observation, storageObservation, persistenceObservation,
            networkObservation, helperObservation,
        ]
        let observationContract = sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(observations).utf8)
        )
        func phase(_ name: String, persistence: String) -> [String: Any] {
            [
                "schema_version": 1,
            "phase": name,
            "scenario_id": "primary-use",
            "scenario_sha256": scenario,
            "initial_data": ["records": []],
            "fixtures": [],
                "actions": actions,
                "observations": observations,
                "action_contract_sha256": actionContract,
                "observation_contract_sha256": observationContract,
                "persistence_expected": persistence,
            ]
        }
        var unsigned: [String: Any] = [
            "schema_version": 1,
            "kind": "localmaxxing_application_use_plan",
            "artifact_sha256": artifact,
            "scan_sha256": scan,
            "app_id": "fixture-app",
            "app_identity_sha256": appIdentity,
            "runtime_build_sha256": runtimeBuild,
            "acceptance_sha256": acceptance,
            "persistence_expectation": persistence,
            "issued_at_ms": nowMS - 1_000,
            "expires_at_ms": nowMS + 60_000,
            "phases": [
                phase("first", persistence: "not_applicable"),
                phase("reopen", persistence: persistence),
            ],
            "authority": "atlas_controller",
            "synthetic": false,
            "test_only": false,
        ]
        let planSHA = sha256(
            Data(try LocalMaxxingRuntimeUsePlan.canonicalJSON(unsigned).utf8)
        )
        unsigned["plan_sha256"] = planSHA
        let planData = try JSONSerialization.data(
            withJSONObject: unsigned,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        let planURL = root.appendingPathComponent("use-plan.json")
        try planData.write(to: planURL)
        let proofURL = URL(
            fileURLWithPath: "/private/tmp/\(artifact).first.json"
        )
        let request = LocalMaxxingRuntimeUseRequest(
            planPath: planURL.path,
            planTransportSHA256: sha256(planData),
            proofPath: proofURL.path,
            phase: .first
        )
        let artifactURL = root.appendingPathComponent("Fixture.lmxapp")
        try Data("fixture".utf8).write(to: artifactURL)
        let activationData = try JSONSerialization.data(withJSONObject: [
            "schema_version": 2,
            "canonical_artifact_path": artifactURL.path,
            "artifact_sha256": artifact,
            "cache_path": root.appendingPathComponent(artifact).path,
            "cache_manifest_sha256": String(repeating: "2", count: 64),
            "resource_namespace": artifact,
            "content_root_path": root.appendingPathComponent(artifact).appendingPathComponent("content").path,
            "entry_resource_path": "index.html",
            "app_id": "fixture-app",
            "name": "Fixture",
            "version": "1.0.0",
            "artifact_role": "generated_application",
            "readiness": "product_ready",
            "product_ready": true,
            "legacy_role": false,
            "runtime_kind": "static_web",
            "launch_mode": "isolated_webview",
            "resource_transport": "app-resource",
            "navigation_policy": "artifact-only",
            "network_policy": "none",
            "filesystem_policy": "read-only-content",
            "window": [
                "width": 900, "height": 640,
                "minimum_width": 320, "minimum_height": 240,
            ],
            "acceptance_workflows": ["primary-use"],
            "cache_reused": false,
        ])
        return PlanFixture(
            root: root,
            request: request,
            activation: try JSONDecoder().decode(
                LocalMaxxingRuntimeActivation.self,
                from: activationData
            ),
            runtimeBuildSHA256: runtimeBuild,
            planSHA256: planSHA,
            nowMS: nowMS
        )
    }

    private func useEvidence(
        fixture: PlanFixture
    ) -> LocalMaxxingRuntimeUseEvidence {
        LocalMaxxingRuntimeUseEvidence(
            schemaVersion: 1,
            kind: "localmaxxing_runtime_use_phase",
            outcome: "passed",
            failureReason: "",
            phase: "first",
            planSHA256: fixture.planSHA256,
            artifactSHA256: fixture.activation.artifactSHA256,
            scanSHA256: String(repeating: "b", count: 64),
            documentPathSHA256: sha256(
                Data(fixture.activation.canonicalArtifactPath.utf8)
            ),
            appID: fixture.activation.appID,
            appIdentitySHA256: String(repeating: "c", count: 64),
            runtimeBuildSHA256: fixture.runtimeBuildSHA256,
            acceptanceSHA256: String(repeating: "e", count: 64),
            scenarioID: "primary-use",
            scenarioSHA256: String(repeating: "1", count: 64),
            actionContractSHA256: String(repeating: "3", count: 64),
            observationContractSHA256: String(repeating: "4", count: 64),
            persistenceExpected: "not_applicable",
            persistenceObserved: "not_applicable",
            persistenceBeforeActionsSHA256: sha256(Data("{}".utf8)),
            persistenceAfterActionsSHA256: sha256(Data("{}".utf8)),
            persistenceChallengeSHA256: sha256(Data(fixture.planSHA256.utf8)),
            persistenceChallengeObserved: false,
            processID: "runtime-100-session",
            hostPID: 100,
            sessionID: "session-one",
            actions: [
                LocalMaxxingRuntimeUseActionEvidence(
                    actionID: "enter-value",
                    kind: "fill",
                    completedAtMS: fixture.nowMS
                ),
            ],
            observations: [],
            networkViolationCount: 0,
            studioStarted: false,
            studioWindowVisible: false,
            generatedWindowCount: 1,
            generatedChildCount: 0,
            openedAtMS: fixture.nowMS,
            usedAtMS: fixture.nowMS + 1,
            closedAtMS: fixture.nowMS + 2,
            controllerOwned: true,
            synthetic: false,
            testOnly: false
        )
    }

    private func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func cleanup(_ fixture: PlanFixture) {
        let proof = URL(fileURLWithPath: fixture.request.proofPath)
        if FileManager.default.fileExists(atPath: proof.path) {
            try? FileManager.default.removeItem(at: proof)
        }
        if FileManager.default.fileExists(atPath: fixture.root.path) {
            try? FileManager.default.removeItem(at: fixture.root)
        }
    }

    @MainActor
    private final class NavigationWitness: NSObject, WKNavigationDelegate {
        var finished = false
        var failure: Error?

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            finished = true
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            failure = error
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            failure = error
        }
    }

    @MainActor
    private func loadedWebView(
        _ html: String,
        guardrail: LocalMaxxingRuntimeNetworkGuard? = nil,
        consumerPlan: LocalMaxxingRuntimeUsePlan? = nil
    ) async throws -> (NSWindow, WKWebView) {
        _ = NSApplication.shared
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        guardrail?.install(on: configuration)
        if let consumerPlan { try LocalMaxxingRuntimeConsumerTrace.install(consumerPlan, on: configuration) }
        let webView = WKWebView(
            frame: NSRect(x: 0, y: 0, width: 640, height: 480),
            configuration: configuration
        )
        let window = NSWindow(
            contentRect: webView.frame,
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        window.animationBehavior = .none
        window.isReleasedWhenClosed = false
        window.contentView = webView
        // Exercise native WebKit without flashing test windows on the desktop.
        XCTAssertFalse(window.isVisible)
        let navigation = NavigationWitness()
        webView.navigationDelegate = navigation
        webView.loadHTMLString(
            html,
            baseURL: URL(string: "https://runtime-test.invalid/")
        )
        for _ in 0..<100 {
            if let failure = navigation.failure {
                webView.navigationDelegate = nil
                window.close()
                throw failure
            }
            // A newly created about:blank document is already "complete".
            // Do not race it against the actual fixture navigation.
            if navigation.finished, let state = try? await webView.evaluateJavaScript(
                "document.readyState"
            ) as? String, state == "complete" {
                webView.navigationDelegate = nil
                return (window, webView)
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        webView.navigationDelegate = nil
        window.close()
        throw LocalMaxxingRuntimeUseError.actionFailed
    }
}

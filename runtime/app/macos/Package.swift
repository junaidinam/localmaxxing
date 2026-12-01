// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "LocalMaxxingRuntimeApp",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(
            name: "LocalMaxxingRuntime",
            targets: ["LocalMaxxingRuntime"]
        ),
        .executable(
            name: "LocalMaxxingRuntimePythonService",
            targets: ["LocalMaxxingRuntimePythonService"]
        )
    ],
    targets: [
        .executableTarget(
            name: "LocalMaxxingRuntime",
            exclude: [
                "LocalMaxxingRuntimeFlowView.swift",
                "LocalMaxxingRuntimeWorkflowLaunchProbe.swift"
            ],
            linkerSettings: [
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "LocalMaxxingRuntimePythonService"
        ),
        .testTarget(
            name: "LocalMaxxingRuntimeTests",
            dependencies: ["LocalMaxxingRuntime"],
            exclude: [
                "LocalMaxxingRuntimeFlowTests.swift"
            ]
        )
    ]
)

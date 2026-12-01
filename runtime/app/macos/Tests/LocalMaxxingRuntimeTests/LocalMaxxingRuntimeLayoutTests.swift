import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeLayoutTests: XCTestCase {
    private var expected: [String: Any] {
        ["viewport": ["width": 360, "height": 800], "critical_selectors": ["#save", "#amount"],
         "horizontal_overflow": false, "unlabeled_controls": [], "overlapping_controls": [],
         "missing_critical_controls": []]
    }

    func testOnlyBoundedCleanLayoutContractIsAdmitted() {
        XCTAssertTrue(LocalMaxxingRuntimeLayout.validExpected(expected))
        for (key, value) in [
            ("viewport", ["width": true, "height": 800] as [String: Any]),
            ("viewport", ["width": 8192, "height": 800]),
            ("critical_selectors", []), ("critical_selectors", ["body *"]),
            ("critical_selectors", ["#save", "#save"]), ("critical_selectors", ["#save\n"]),
            ("horizontal_overflow", 0), ("horizontal_overflow", true),
            ("unlabeled_controls", ["#amount"])
        ] as [(String, Any)] {
            var changed = expected
            changed[key] = value
            XCTAssertFalse(LocalMaxxingRuntimeLayout.validExpected(changed), key)
        }
        var extra = expected
        extra["javascript"] = "arbitrary()"
        XCTAssertFalse(LocalMaxxingRuntimeLayout.validExpected(extra))
    }
}

import XCTest
@testable import PortGate

final class ValidationAndFormattingTests: XCTestCase {
    func testStrictIPLiteralValidation() {
        // Valid IPv4 & IPv6 literals
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("127.0.0.1"))
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("192.168.1.50"))
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("10.0.0.1"))
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("::1"))
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("fe80::1"))
        XCTAssertTrue(PortGateValidator.isValidIPLiteral("2001:db8::abcd"))

        // Rejected hostnames, whitespace, brackets, ports, and zone IDs
        XCTAssertFalse(PortGateValidator.isValidIPLiteral(""))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("localhost"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("db.internal"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral(" 127.0.0.1"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("127.0.0.1 "))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("127.0.0.1:22"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("[::1]"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("fe80::1%en0"))
        XCTAssertFalse(PortGateValidator.isValidIPLiteral("999.1.1.1"))
    }

    func testPortRangeValidation() {
        XCTAssertEqual(PortGateValidator.parsePort("1"), 1)
        XCTAssertEqual(PortGateValidator.parsePort("22"), 22)
        XCTAssertEqual(PortGateValidator.parsePort("65535"), 65535)
        XCTAssertEqual(PortGateValidator.parsePort(" 443 "), 443)

        XCTAssertNil(PortGateValidator.parsePort(""))
        XCTAssertNil(PortGateValidator.parsePort("0"))
        XCTAssertNil(PortGateValidator.parsePort("65536"))
        XCTAssertNil(PortGateValidator.parsePort("-1"))
        XCTAssertNil(PortGateValidator.parsePort("80a"))
    }

    func testDraftRowValidationRespectsAllowedProtocolsAndRemarkLimits() {
        let invalidRow = MappingDraftRow(
            protocol: .udp,
            targetIp: "localhost",
            targetPortText: "0",
            remark: String(repeating: "a", count: 256)
        )
        let res = invalidRow.validate(allowedProtocols: .tcp)
        XCTAssertFalse(res.isValid)
        XCTAssertNotNil(res.ipError)
        XCTAssertNotNil(res.portError)
        XCTAssertNotNil(res.protocolError)
        XCTAssertNotNil(res.remarkError)
        XCTAssertNil(invalidRow.toRuleInput())

        let validRow = MappingDraftRow(
            localRuleId: "rule-plc",
            protocol: .tcp,
            targetIp: "192.168.5.20",
            targetPortText: "502",
            remark: "Modbus"
        )
        XCTAssertTrue(validRow.validate(allowedProtocols: .tcp).isValid)
        let input = validRow.toRuleInput()
        XCTAssertEqual(input?.localRuleId, "rule-plc")
        XCTAssertEqual(input?.targetIp, "192.168.5.20")
        XCTAssertEqual(input?.targetPort, 502)
        XCTAssertEqual(input?.remark, "Modbus")
    }

    func testDurationAndByteFormatting() {
        XCTAssertEqual(PortGateFormatter.formatCountdown(seconds: 0), "00:00")
        XCTAssertEqual(PortGateFormatter.formatCountdown(seconds: 75), "01:15")
        XCTAssertEqual(PortGateFormatter.formatCountdown(seconds: 3661), "01:01:01")

        XCTAssertEqual(PortGateFormatter.formatCompactCountdown(seconds: 45), "45s")
        XCTAssertEqual(PortGateFormatter.formatCompactCountdown(seconds: 605), "10m05s")
        XCTAssertEqual(PortGateFormatter.formatCompactCountdown(seconds: 1200), "20m")
        XCTAssertEqual(PortGateFormatter.formatCompactCountdown(seconds: 7260), "2h01m")

        XCTAssertEqual(PortGateFormatter.formatDurationChinese(seconds: 1800), "30 分钟")
        XCTAssertEqual(PortGateFormatter.formatDurationChinese(seconds: 3600), "1 小时")
        XCTAssertEqual(PortGateFormatter.formatDurationChinese(seconds: 5400), "1 小时 30 分钟")

        XCTAssertEqual(PortGateFormatter.formatBytes(0), "0 B")
        XCTAssertEqual(PortGateFormatter.formatBytes(1536), "1.5 KB")
        XCTAssertEqual(PortGateFormatter.formatBytes(2 * 1024 * 1024), "2.0 MB")
        XCTAssertEqual(PortGateFormatter.formatBytes(3 * 1024 * 1024 * 1024), "3.00 GB")
    }

    func testPublicAccessListFormatting() {
        let mappings = [
            ClientMappingSnapshot(
                localRuleId: "r1",
                protocol: .tcp,
                targetIp: "192.168.1.50",
                targetPort: 22,
                remark: "SSH",
                publicAddr: "198.51.100.10:20105",
                status: .listening
            ),
            ClientMappingSnapshot(
                localRuleId: "r2",
                protocol: .udp,
                targetIp: "192.168.1.51",
                targetPort: 53,
                remark: "",
                publicAddr: nil,
                status: .pendingApproval
            )
        ]

        let text = PortGateFormatter.formatPublicAccessList(
            identityName: "Factory-A",
            mappings: mappings
        )
        XCTAssertTrue(text.contains("Factory-A"))
        XCTAssertTrue(text.contains("TCP  198.51.100.10:20105  ->  192.168.1.50:22  # SSH"))
        XCTAssertFalse(text.contains("192.168.1.51"))
    }

    func testPathResolutionRespectsEnvOverridesAndBundleSibling() {
        let bundleURL = URL(fileURLWithPath: "/Applications/PortGate.app")
        XCTAssertEqual(
            PortGatePaths.resolveBootstrapHintDir(environment: [:], bundleURL: bundleURL),
            "/Applications"
        )
        XCTAssertEqual(
            PortGatePaths.resolveBootstrapHintDir(
                environment: [PortGatePaths.bootstrapHintDirEnvKey: "/tmp/custom-hint"],
                bundleURL: bundleURL
            ),
            "/tmp/custom-hint"
        )
        XCTAssertEqual(
            PortGatePaths.resolveConfigDir(
                environment: [PortGatePaths.configDirEnvKey: "/tmp/custom-cfg"]
            ),
            "/tmp/custom-cfg"
        )
    }

    func testBootstrapHintDirResolvesGatekeeperAppTranslocation() {
        let translocatedURL = URL(
            fileURLWithPath: "/private/var/folders/ab/cd/T/AppTranslocation/11111111-2222-3333-4444-555555555555/d/PortGate.app"
        )
        let originalURL = URL(
            fileURLWithPath: "/Users/ops/Downloads/portgate-plant-a-macos-arm64/PortGate.app"
        )

        let resolved = PortGatePaths.resolveBootstrapHintDir(
            environment: [:],
            bundleURL: translocatedURL,
            resolveTranslocatedURL: { input in
                XCTAssertEqual(input, translocatedURL)
                return originalURL
            }
        )
        XCTAssertEqual(resolved, "/Users/ops/Downloads/portgate-plant-a-macos-arm64")

        // Non-translocated real paths pass through Security.framework unchanged
        let normalURL = URL(fileURLWithPath: "/Applications")
        XCTAssertEqual(PortGatePaths.resolveOriginalBundleURL(normalURL), normalURL)
    }
}

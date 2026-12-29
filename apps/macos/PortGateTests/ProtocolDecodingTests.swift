import XCTest
@testable import PortGate

final class ProtocolDecodingTests: XCTestCase {
    func testFullClientStateSnapshotDecoding() throws {
        let json = """
        {
          "identity": {
            "loaded": true,
            "identity_id": "01950000-0000-7000-8000-000000000001",
            "identity_name": "Plant-A-Delivery",
            "server_addr": "tunnel.example.com:443",
            "approval_mode": "manual",
            "quota": {
              "max_mappings_per_session": 10,
              "allowed_protocols": "both",
              "max_single_duration_sec": 28800,
              "max_total_duration_sec": 86400,
              "bandwidth_limit_kbps": 10240
            }
          },
          "connection": {
            "phase": "connected",
            "transport": "quic",
            "rtt_ms": 23,
            "reconnect_in_sec": null,
            "last_error_code": null,
            "last_error_msg": null
          },
          "session": {
            "session_id": "01950000-0000-7000-8000-000000000002",
            "session_remark": "Line-2 PLC debug",
            "status": "pending_renewal",
            "remaining_sec": 780,
            "expires_at_ms": 1767000000000,
            "pending_approval": {
              "approval_id": "01950000-0000-7000-8000-000000000003",
              "request_type": "session_renew",
              "created_at_ms": 1766999000000
            },
            "terminate_reason": null,
            "terminate_msg": null,
            "expiring_soon": true
          },
          "mappings": [
            {
              "local_rule_id": "rule-ssh",
              "mapping_id": "01950000-0000-7000-8000-000000000004",
              "protocol": "tcp",
              "target_ip": "192.168.10.50",
              "target_port": 22,
              "remark": "Gateway SSH",
              "public_addr": "203.0.113.10:20105",
              "status": "listening",
              "target_health": "ok",
              "probe_rtt_ms": 2,
              "probe_error": null,
              "active_conns": 3,
              "bytes_in": 1048576,
              "bytes_out": 524288,
              "decision_note": "Approved for maintenance"
            },
            {
              "local_rule_id": "rule-dns",
              "protocol": "udp",
              "target_ip": "::1",
              "target_port": 5353,
              "status": "pending_approval"
            }
          ]
        }
        """

        let snapshot = try PortGateJSON.makeDecoder().decode(
            ClientStateSnapshot.self,
            from: Data(json.utf8)
        )

        XCTAssertTrue(snapshot.identity.loaded)
        XCTAssertEqual(snapshot.identity.identityName, "Plant-A-Delivery")
        XCTAssertEqual(snapshot.identity.approvalMode, .manual)
        XCTAssertEqual(snapshot.identity.quota?.maxMappingsPerSession, 10)
        XCTAssertEqual(snapshot.identity.quota?.allowedProtocols, .both)
        XCTAssertEqual(snapshot.identity.quota?.bandwidthLimitKbps, 10240)

        XCTAssertEqual(snapshot.connection.phase, .connected)
        XCTAssertEqual(snapshot.connection.transport, .quic)
        XCTAssertEqual(snapshot.connection.rttMs, 23)

        XCTAssertEqual(snapshot.session.status, .pendingRenewal)
        XCTAssertEqual(snapshot.session.remainingSec, 780)
        XCTAssertTrue(snapshot.session.expiringSoon)
        XCTAssertEqual(snapshot.session.pendingApproval?.requestType, .sessionRenew)

        XCTAssertEqual(snapshot.mappings.count, 2)
        let first = snapshot.mappings[0]
        XCTAssertEqual(first.protocol, .tcp)
        XCTAssertEqual(first.publicAddr, "203.0.113.10:20105")
        XCTAssertEqual(first.status, .listening)
        XCTAssertEqual(first.targetHealth, .ok)
        XCTAssertEqual(first.probeRttMs, 2)
        XCTAssertEqual(first.activeConns, 3)
        XCTAssertEqual(first.bytesIn, 1_048_576)
        XCTAssertEqual(first.bytesOut, 524_288)
        XCTAssertEqual(first.decisionNote, "Approved for maintenance")

        let second = snapshot.mappings[1]
        XCTAssertEqual(second.protocol, .udp)
        XCTAssertEqual(second.formattedTarget, "[::1]:5353")
        XCTAssertEqual(second.status, .pendingApproval)
        XCTAssertEqual(second.targetHealth, .unknown)
        XCTAssertEqual(second.activeConns, 0)
    }

    func testMinimalSnapshotWithOmittedDefaultsDecodesCleanly() throws {
        let json = """
        {
          "identity": { "loaded": false },
          "connection": { "phase": "disconnected", "transport": "none" },
          "session": {}
        }
        """
        let snapshot = try PortGateJSON.makeDecoder().decode(
            ClientStateSnapshot.self,
            from: Data(json.utf8)
        )
        XCTAssertFalse(snapshot.identity.loaded)
        XCTAssertEqual(snapshot.connection.phase, .disconnected)
        XCTAssertEqual(snapshot.session.sessionRemark, "")
        XCTAssertFalse(snapshot.session.expiringSoon)
        XCTAssertTrue(snapshot.mappings.isEmpty)
    }

    func testLogEventAndFfiResponseDecoding() throws {
        let logJson = """
        {"ts_ms":1767000123456,"level":"warn","module":"engine","message":"reconnecting in 2s"}
        """
        let log = try PortGateJSON.makeDecoder().decode(LogEvent.self, from: Data(logJson.utf8))
        XCTAssertEqual(log.tsMs, 1_767_000_123_456)
        XCTAssertEqual(log.level, .warn)
        XCTAssertEqual(log.module, "engine")
        XCTAssertEqual(log.message, "reconnecting in 2s")

        let errJson = """
        {"ok":false,"code":"PORT_POOL_EXHAUSTED","message":"no ports available"}
        """
        let errResp = try PortGateJSON.makeDecoder().decode(
            FfiResponse<FfiCommandAcceptedData>.self,
            from: Data(errJson.utf8)
        )
        XCTAssertFalse(errResp.ok)
        XCTAssertEqual(errResp.code, .portPoolExhausted)
        XCTAssertEqual(errResp.message, "no ports available")
        XCTAssertNil(errResp.data)

        // Unknown future error codes decode gracefully without throwing
        let futureErrJson = """
        {"ok":false,"code":"FUTURE_SERVER_ERROR","message":"future code"}
        """
        let futureResp = try PortGateJSON.makeDecoder().decode(
            FfiResponse<FfiCommandAcceptedData>.self,
            from: Data(futureErrJson.utf8)
        )
        XCTAssertEqual(futureResp.code, .unknown("FUTURE_SERVER_ERROR"))
    }

    func testMappingRuleInputEncodesCanonicalSnakeCaseKeys() throws {
        let rules = [
            MappingRuleInput(
                localRuleId: "rule-1",
                protocol: .tcp,
                targetIp: "192.168.1.50",
                targetPort: 22,
                remark: "SSH"
            )
        ]
        let data = try PortGateJSON.makeEncoder().encode(rules)
        let obj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: data) as? [[String: Any]]
        )
        XCTAssertEqual(obj.count, 1)
        XCTAssertEqual(obj[0]["local_rule_id"] as? String, "rule-1")
        XCTAssertEqual(obj[0]["protocol"] as? String, "tcp")
        XCTAssertEqual(obj[0]["target_ip"] as? String, "192.168.1.50")
        XCTAssertEqual(obj[0]["target_port"] as? Int, 22)
        XCTAssertEqual(obj[0]["remark"] as? String, "SSH")
    }
}

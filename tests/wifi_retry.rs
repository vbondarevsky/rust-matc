#![cfg(feature = "ble")]

use matc::{
    messages::ProtocolMessageHeader as Header, verify_empty_fabrics, AddWifiReply, BleSetupFailure,
    BleSetupStep,
};

fn response(opcode: u8) -> Header {
    Header {
        exchange_flags: 0,
        opcode,
        exchange_id: 42,
        protocol_id: Header::PROTOCOL_ID_INTERACTION,
        ack_counter: 0,
    }
}

#[test]
fn retry_requires_one_complete_report_for_the_root_fabric_count() {
    let report = [
        0x15, 0x36, 1, 0x15, 0x35, 1, // ReportData, AttributeReports, AttributeData
        0x37, 1, 0x24, 2, 0, 0x24, 3, 0x3e, 0x24, 4, 3, 0x18, // path
        0x24, 2, 0, 0x18, 0x18, 0x18, 0x24, 0xff, 1, 0x18,
    ];
    let mut header = response(Header::INTERACTION_OPCODE_REPORT_DATA);
    verify_empty_fabrics(&header, &report, 42).unwrap();
    for cut in 0..report.len() {
        assert!(verify_empty_fabrics(&header, &report[..cut], 42).is_err());
    }
    for (offset, value) in [(10, 1), (13, 0x31), (16, 2), (18, 0x20), (20, 1)] {
        let mut bad = report;
        bad[offset] = value;
        assert!(verify_empty_fabrics(&header, &bad, 42).is_err());
    }
    for extra in [&[0x29, 3][..], &report[3..23]] {
        let mut bad = report.to_vec();
        let at = if extra.len() == 2 { 24 } else { 23 };
        bad.splice(at..at, extra.iter().copied());
        assert!(verify_empty_fabrics(&header, &bad, 42).is_err());
    }
    assert!(verify_empty_fabrics(&header, &report, 41).is_err());
    header.exchange_flags = Header::FLAG_INITIATOR;
    assert!(verify_empty_fabrics(&header, &report, 42).is_err());
}

#[test]
fn wifi_needs_a_correlated_network_response_not_just_protocol_success() {
    let invoke = response(Header::INTERACTION_OPCODE_INVOKE_RESP);
    let status = response(Header::INTERACTION_OPCODE_STATUS_RESP);
    let reply = |header: &Header, bytes: &[u8]| {
        AddWifiReply::inspect(header, bytes, 42)
            .require_accepted()
            .err()
            .map(|err| err.downcast::<BleSetupFailure>().unwrap())
    };
    let mut network = vec![
        0x15, 0x36, 1, 0x15, 0x35, 0, 0x37, 0, 0x24, 0, 0, 0x24, 1, 0x31, 0x24, 2, 5, 0x18, 0x35,
        1, 0x24, 0, 0, 0x24, 2, 0, 0x18, 0x18, 0x18, 0x18, 0x24, 0xff, 1, 0x18,
    ];
    assert_eq!(reply(&invoke, &network), None);
    let other = Some(BleSetupFailure::Other(BleSetupStep::AddWifi));
    let mut wrong = response(Header::INTERACTION_OPCODE_INVOKE_RESP);
    wrong.exchange_id += 1;
    assert_eq!(reply(&wrong, &network), other);
    network.drain(23..26); // NetworkIndex is not required on rejection.
    network[22] = 2;
    assert_eq!(
        reply(&invoke, &network),
        Some(BleSetupFailure::Rejected(BleSetupStep::AddWifi, 2))
    );
    network[16] = 2;
    assert_eq!(reply(&invoke, &network), other);
    network[22] = 0;
    network[5] = 1; // CommandStatusIB instead of CommandDataIB
    let unconfirmed = Some(BleSetupFailure::WifiNotConfirmed);
    assert_eq!(reply(&invoke, &network), unconfirmed);
    assert_eq!(
        reply(&status, &[0x15, 0x24, 0, 0, 0x24, 0xff, 1, 0x18]),
        unconfirmed
    );
}

#[test]
fn wifi_rejects_noncanonical_or_partial_success() {
    let h = response(Header::INTERACTION_OPCODE_INVOKE_RESP);
    let ok = [
        0x15, 0x36, 1, 0x15, 0x35, 0, 0x37, 0, 0x24, 0, 0, 0x24, 1, 0x31, 0x24, 2, 5, 0x18, 0x35,
        1, 0x24, 0, 0, 0x24, 2, 0, 0x18, 0x18, 0x18, 0x18, 0x24, 0xff, 1, 0x18,
    ];
    let accepts = |body: &[u8]| {
        AddWifiReply::inspect(&h, body, 42)
            .require_accepted()
            .is_ok()
    };
    let mut signed = ok;
    signed[20] = 0x20;
    let mut chunks = ok.to_vec();
    chunks.splice(30..30, [0x29, 2]);
    assert_eq!(
        [accepts(&ok[..23]), accepts(&signed), accepts(&chunks)],
        [false; 3]
    );
    for cut in 0..ok.len() {
        assert!(!accepts(&ok[..cut]), "cut at {cut}");
    }
    for (at, extra) in [
        (23, vec![0x24, 0, 0]),
        (17, vec![0x24, 2, 5]),
        (29, ok[3..29].to_vec()),
        (ok.len(), vec![0x18]),
    ] {
        let mut bad = ok.to_vec();
        bad.splice(at..at, extra);
        assert!(!accepts(&bad));
    }
    let mut complete = ok.to_vec();
    complete.splice(30..30, [0x28, 2]);
    complete.splice(23..26, [0x2c, 1, 2, b'o', b'k', 0x24, 2, 1]);
    assert!(accepts(&complete));
}

#[test]
fn wifi_success_requires_a_possible_unsigned_network_index() {
    let h = response(Header::INTERACTION_OPCODE_INVOKE_RESP);
    let result = |index: &[u8]| {
        let mut body = vec![
            0x15, 0x36, 1, 0x15, 0x35, 0, 0x37, 0, 0x24, 0, 0, 0x24, 1, 0x31, 0x24, 2, 5, 0x18,
            0x35, 1, 0x24, 0, 0,
        ];
        body.extend(index);
        body.extend([0x18, 0x18, 0x18, 0x18, 0x24, 0xff, 1, 0x18]);
        AddWifiReply::inspect(&h, &body, 42).require_accepted()
    };
    for index in [0, 1, 254] {
        result(&[0x24, 2, index]).unwrap();
    }
    for field in [
        &[][..],
        &[0x24, 2, 255],
        &[0x25, 2, 0, 1],
        &[0x20, 2, 0],
        &[0x34, 2],
        &[0x24, 2, 0, 0x24, 2, 1],
    ] {
        let failure = result(field).unwrap_err();
        assert_eq!(
            failure.downcast_ref::<BleSetupFailure>(),
            Some(&BleSetupFailure::Other(BleSetupStep::AddWifi))
        );
    }
}

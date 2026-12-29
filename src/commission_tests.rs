//! Offline exchanges at the BLE commissioning boundary.
use crate::{
    certmanager::FileCertManager,
    commission::{commission_ble_phase, provision_network},
    fabric::Fabric,
    messages::{Message, ProtocolMessageHeader as Header},
    retransmit::RetrContext,
    session::Session,
    transport::ConnectionTrait,
    BleSetupFailure, BleSetupStep, NetworkCreds,
};
use anyhow::Result;
use std::{sync::Mutex, time::Duration};

#[derive(Default)]
struct Link {
    sent: Mutex<Vec<Message>>,
    report: Option<Vec<u8>>,
    fail_ack: bool,
    add: Option<Vec<u8>>,
    connect: Option<(Header, Vec<u8>)>,
}

fn header(opcode: u8, exchange_id: u16) -> Header {
    Header {
        exchange_flags: 0,
        opcode,
        exchange_id,
        protocol_id: Header::PROTOCOL_ID_INTERACTION,
        ack_counter: 0,
    }
}

fn network(command: u8, status: u8) -> Vec<u8> {
    let field: &[u8] = match (command, status) {
        (5, 0) => &[0x24, 2, 0], // NetworkIndex
        (7, _) => &[0x34, 2],    // ErrorValue: null
        _ => &[],
    };
    network_with_field(command, status, field)
}

fn network_with_field(command: u8, status: u8, field: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0x15, 0x28, 0, 0x36, 1, 0x15, 0x35, 0, 0x37, 0, 0x24, 0, 0, 0x24, 1, 0x31, 0x24, 2,
        command, 0x18, 0x35, 1, 0x24, 0, status,
    ];
    body.extend(field);
    body.extend([0x18, 0x18, 0x18, 0x18, 0x24, 0xff, 10, 0x18]);
    body
}

#[async_trait::async_trait]
impl ConnectionTrait for Link {
    fn is_reliable(&self) -> bool {
        true
    }

    async fn send(&self, bytes: &[u8]) -> Result<()> {
        let msg = Message::decode(bytes)?;
        let opcode = msg.protocol_header.opcode;
        self.sent.lock().unwrap().push(msg);
        if self.fail_ack && opcode == Header::INTERACTION_OPCODE_STATUS_RESP {
            anyhow::bail!("status send failed");
        }
        Ok(())
    }

    async fn receive(&self, _: Duration) -> Result<Vec<u8>> {
        let sent = self.sent.lock().unwrap();
        let request = &sent.last().unwrap().protocol_header;
        let mut frame = if let Some(report) = &self.report {
            // Stop the simulation at the first write.
            anyhow::ensure!(sent.len() == 1, "end of simulated read");
            let mut data =
                header(Header::INTERACTION_OPCODE_REPORT_DATA, request.exchange_id).encode()?;
            data.extend(report);
            data
        } else if sent.len() == 1 {
            let mut data =
                header(Header::INTERACTION_OPCODE_INVOKE_RESP, request.exchange_id).encode()?;
            data.extend(self.add.clone().unwrap_or_else(|| network(5, 0)));
            data
        } else {
            let (h, reply) = self.connect.as_ref().unwrap();
            let mut data = h.encode()?;
            data.extend(reply);
            data
        };
        let mut bytes = crate::messages::MessageHeader {
            flags: 0,
            security_flags: 0,
            session_id: 0,
            message_counter: 46,
            source_node_id: None,
            destination_node_id: None,
        }
        .encode()?;
        bytes.append(&mut frame);
        Ok(bytes)
    }
}

#[tokio::test]
async fn connect_requires_one_correlated_network_result_for_wifi_and_thread() {
    let invoke = Header::INTERACTION_OPCODE_INVOKE_RESP;
    for creds in [
        NetworkCreds::WiFi {
            ssid: vec![1],
            creds: vec![],
        },
        NetworkCreds::Thread {
            dataset: vec![2, 8, 1, 2, 3, 4, 5, 6, 7, 8],
        },
    ] {
        let check = |h, body| {
            let creds = &creds;
            async move {
                let link = Link {
                    connect: Some((h, body)),
                    ..Link::default()
                };
                let session = Session::new();
                let mut ctx = RetrContext::new(&link, &session);
                let result = provision_network(&mut ctx, creds, 21, 22).await;
                assert_eq!(link.sent.lock().unwrap().len(), 2);
                result
                    .err()
                    .map(|e| e.downcast::<BleSetupFailure>().unwrap())
            }
        };
        let ok = network(7, 0);
        assert_eq!(check(header(invoke, 22), ok.clone()).await, None);
        let other = Some(BleSetupFailure::Other(BleSetupStep::ConnectNetwork));
        assert_eq!(check(header(invoke, 21), network(5, 0)).await, other);
        assert_eq!(check(header(invoke, 22), network(5, 0)).await, other);
        for code in [0, 7] {
            let body = network(7, code);
            for invalid in [
                &[][..],                               // missing ErrorValue (not the same as null)
                &[0x24, 2, 0],                         // unsigned
                &[0x23, 2, 0, 0, 0, 0x80, 0, 0, 0, 0], // i32::MAX + 1
                &[0x34, 2, 0x34, 2],                   // duplicate
            ] {
                assert_eq!(
                    check(header(invoke, 22), network_with_field(7, code, invalid)).await,
                    other
                );
            }
            assert_eq!(check(header(invoke, 21), body.clone()).await, other);
            assert_eq!(
                check(
                    header(Header::INTERACTION_OPCODE_REPORT_DATA, 22),
                    body.clone()
                )
                .await,
                other
            );
            let mut wrong = header(invoke, 22);
            wrong.exchange_flags = Header::FLAG_INITIATOR;
            assert_eq!(check(wrong, body.clone()).await, other);
            let mut wrong = header(invoke, 22);
            wrong.protocol_id += 1;
            assert_eq!(check(wrong, body.clone()).await, other);
            for offset in [12, 15, 18, 22] {
                let mut bad = body.clone();
                bad[offset] ^= 1;
                assert_eq!(check(header(invoke, 22), bad).await, other);
            }
        }
        for (at, extra) in [
            (25, vec![0x24, 0, 1]),
            (30, ok[5..30].to_vec()),
            (31, vec![0x29, 2]),
        ] {
            let mut bad = ok.clone();
            bad.splice(at..at, extra);
            assert_eq!(check(header(invoke, 22), bad).await, other);
        }
        let mut optional = ok.clone();
        optional.splice(25..25, [0x2c, 1, 0]);
        assert_eq!(check(header(invoke, 22), optional).await, None);
        let zero = network_with_field(7, 0, &[0x20, 2, 0]);
        assert_eq!(check(header(invoke, 22), zero).await, None);
        let signed = network_with_field(7, 7, &[0x22, 2, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            check(header(invoke, 22), signed).await,
            Some(BleSetupFailure::Rejected(BleSetupStep::ConnectNetwork, 7))
        );
        assert_eq!(
            check(header(invoke, 22), network(7, 7)).await,
            Some(BleSetupFailure::Rejected(BleSetupStep::ConnectNetwork, 7))
        );
    }
}

#[tokio::test]
async fn retry_finishes_the_read_exchange_before_arming() {
    let read = Header::INTERACTION_OPCODE_READ_REQ;
    let ack = Header::INTERACTION_OPCODE_STATUS_RESP;
    let arm = Header::INTERACTION_OPCODE_INVOKE_REQ;
    for (suppress, fail_ack, expected) in [
        (None, false, vec![read, ack, arm]),
        (Some(false), false, vec![read, ack, arm]),
        (Some(true), false, vec![read, arm]),
        (Some(false), true, vec![read, ack]),
    ] {
        let mut report = vec![
            0x15, 0x36, 1, 0x15, 0x35, 1, 0x37, 1, 0x24, 2, 0, 0x24, 3, 0x3e, 0x24, 4, 3, 0x18,
            0x24, 2, 0, 0x18, 0x18, 0x18,
        ];
        if let Some(value) = suppress {
            report.extend([if value { 0x29 } else { 0x28 }, 4]);
        }
        report.extend([0x24, 0xff, 10, 0x18]);
        let link = Link {
            report: Some(report),
            fail_ack,
            ..Link::default()
        };
        let result = commission_ble_phase(
            &link,
            &mut Session::new(),
            &Fabric::new(1, 1, &[], &[]),
            FileCertManager::new(1, "unused").as_ref(),
            1,
            1,
            &NetworkCreds::WiFiRetry {
                ssid: vec![],
                creds: vec![],
            },
        )
        .await;
        let err = result.unwrap_err();
        let sent = link.sent.lock().unwrap();
        assert_eq!(
            sent.iter()
                .map(|m| m.protocol_header.opcode)
                .collect::<Vec<_>>(),
            expected
        );
        if suppress != Some(true) {
            assert_eq!(
                sent[1].protocol_header.exchange_id,
                sent[0].protocol_header.exchange_id
            );
            assert_eq!(sent[1].protocol_header.ack_counter, 46);
            assert_ne!(
                sent[1].protocol_header.exchange_flags & Header::FLAG_INITIATOR,
                0
            );
            assert_eq!(sent[1].tlv.get_int(&[0]), Some(0));
        }
        let phase = if fail_ack {
            BleSetupStep::ReadFabrics
        } else {
            BleSetupStep::ArmFailSafe
        };
        assert_eq!(
            err.downcast_ref::<BleSetupFailure>(),
            Some(&BleSetupFailure::Other(phase))
        );
    }
}

#[tokio::test]
async fn incomplete_add_never_sends_connect_network() {
    let ok = network(5, 0);
    let mut signed = ok.clone();
    signed[22] = 0x20;
    let mut chunked = ok.clone();
    chunked.splice(32..32, [0x29, 2]);
    for body in [
        signed,
        chunked,
        ok[..25].to_vec(),
        network_with_field(5, 0, &[]),
        network_with_field(5, 0, &[0x24, 2, 255]),
    ] {
        let link = Link {
            add: Some(body),
            ..Link::default()
        };
        let session = Session::new();
        let mut ctx = RetrContext::new(&link, &session);
        let creds = NetworkCreds::WiFi {
            ssid: vec![1],
            creds: vec![],
        };
        let failure = provision_network(&mut ctx, &creds, 21, 22)
            .await
            .unwrap_err();
        assert_eq!(
            failure.downcast_ref::<BleSetupFailure>(),
            Some(&BleSetupFailure::Other(BleSetupStep::AddWifi))
        );
        assert_eq!(link.sent.lock().unwrap().len(), 1);
    }
}

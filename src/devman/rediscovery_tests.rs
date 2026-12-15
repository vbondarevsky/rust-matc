//! Public commissioning, discovery and connect entrypoints, loopback PASE/CASE,
//! in-memory DNS, and the same sync fault injection as registry tests.
use super::*;
use crate::{
    connection_budget::{ConnectBusy, ConnectDeadline},
    messages::{
        Message, ProtocolMessageHeader, SecureChannelGeneralCode, SecureChannelProtocolCode,
    },
    util::fileutil::{SyncTarget, FAIL_SYNC, OPEN_ATTEMPTS},
};
use std::{fs, future::Future, path::PathBuf};
use tokio::{
    net::UdpSocket,
    time::{timeout, Instant},
};

const NODE: u64 = 7;
const LIMIT: Duration = Duration::from_secs(5);

struct Fixture {
    dm: DeviceManager,
    old: UdpSocket,
    new: UdpSocket,
    path: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.path.parent().unwrap());
    }
}

async fn fixture() -> (Fixture, impl Future<Output = ()>) {
    let dir = std::env::temp_dir().join(format!("matc-route-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("devices.json");
    let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = ManagerConfig {
        fabric_id: 1,
        controller_id: 2,
        local_address: "127.0.0.1:0".into(),
    };
    let base_path = dir.to_str().unwrap().to_owned();
    let cm = certmanager::FileCertManager::new(config.fabric_id, &config::pem_path(&base_path));
    cm.bootstrap().unwrap();
    let certmanager: Arc<dyn certmanager::CertManager> = cm;
    let transport = transport::Transport::new(&config.local_address)
        .await
        .unwrap();
    let controller =
        controller::Controller::new(&certmanager, &transport, config.fabric_id).unwrap();
    let fabric = Fabric::new(
        config.fabric_id,
        0,
        &certmanager.get_ca_public_key().unwrap(),
        &[],
    );
    let (mdns, answer) = mdns2::isolated_service(mdns2::ServiceRegistration {
        service_type: "_matter._tcp.local".into(),
        instance_name: format!(
            "{}-{NODE:016X}",
            hex::encode_upper(fabric.compressed().unwrap())
        ),
        port: new.local_addr().unwrap().port(),
        hostname: "test.local".into(),
        txt_records: vec![
            ("SII".into(), "801".into()),
            ("SAI".into(), "302".into()),
            ("SAT".into(), "4003".into()),
        ],
        ttl: 60,
        subtypes: vec![],
        ips_v4: None,
        ips_v6: None,
    });
    let mut registry = device::DeviceRegistry::load(path.to_str().unwrap()).unwrap();
    for (node_id, name) in [(NODE, "target"), (8, "peer")] {
        registry
            .add(Device {
                node_id,
                address: old.local_addr().unwrap().to_string(),
                name: name.into(),
                ..Default::default()
            })
            .unwrap();
    }
    let dm = DeviceManager {
        base_path,
        config,
        transport,
        controller,
        certmanager,
        registry: std::sync::Mutex::new(registry),
        mdns,
    };
    OPEN_ATTEMPTS.set(0);
    (Fixture { dm, old, new, path }, answer)
}

// Reject the first CASE. A typed BUSY on the *new* socket proves that the
// controller tried the new route without claiming a successful handshake.
async fn respond(socket: &UdpSocket, busy: bool) {
    respond_to(socket, ProtocolMessageHeader::OPCODE_CASE_SIGMA1, busy).await;
}

async fn respond_to(socket: &UdpSocket, opcode: u8, busy: bool) {
    let mut buf = [0; 2048];
    let (n, from) = socket.recv_from(&mut buf).await.unwrap();
    let packet = Message::decode(&buf[..n]).unwrap();
    assert_eq!(packet.protocol_header.opcode, opcode);
    let (general, protocol) = if busy {
        (
            SecureChannelGeneralCode::Busy,
            SecureChannelProtocolCode::Busy,
        )
    } else {
        (
            SecureChannelGeneralCode::Failure,
            SecureChannelProtocolCode::InvalidParameter,
        )
    };
    let mut body = crate::device_messages::status_report(
        packet.protocol_header.exchange_id,
        general as u16,
        0,
        protocol as u16,
        packet.message_header.message_counter.into(),
    )
    .unwrap();
    if busy {
        body.extend_from_slice(&60_000u32.to_le_bytes());
    }
    let bytes = crate::session::Session::new()
        .encode_message(&body)
        .unwrap();
    socket.send_to(&bytes, from).await.unwrap();
}

fn assert_route(f: &Fixture, replaced: bool) {
    let stored = device::DeviceRegistry::load(f.path.to_str().unwrap()).unwrap();
    let expected = if replaced { &f.new } else { &f.old };
    let intervals = if replaced {
        (Some(801), Some(302), Some(4003))
    } else {
        (None, None, None)
    };
    for rows in [f.dm.list_devices().unwrap(), stored.list().to_vec()] {
        assert_eq!(rows.len(), 2);
        let d = &rows[0];
        assert_eq!(d.address, expected.local_addr().unwrap().to_string());
        assert_eq!((d.sii_ms, d.sai_ms, d.sat_ms), intervals);
        assert_eq!(rows[1].address, f.old.local_addr().unwrap().to_string());
        assert_eq!((rows[1].node_id, rows[1].sii_ms), (8, None));
    }
}

#[tokio::test]
async fn explicit_discovery_returns_the_write_outcome_and_replaces_once() {
    for fault in [
        None,
        Some(SyncTarget::File),
        #[cfg(unix)]
        Some(SyncTarget::Directory),
    ] {
        let (f, answer) = fixture().await;
        FAIL_SYNC.set(fault);
        let (result, ()) = tokio::join!(f.dm.discover_device(NODE, LIMIT), answer);
        if fault.is_some() {
            let error = result.unwrap_err();
            assert!(error.is::<std::io::Error>());
            assert_eq!(
                error.is::<DurabilityUnconfirmed>(),
                fault == Some(SyncTarget::Directory)
            );
        } else {
            assert_eq!(result.unwrap(), f.new.local_addr().unwrap().to_string());
        }
        assert_eq!(OPEN_ATTEMPTS.get(), 1);
        assert_route(&f, fault != Some(SyncTarget::File));
    }
}

#[tokio::test]
async fn connect_until_uses_visible_route_after_directory_sync_failure_but_not_file_failure() {
    for fault in [
        None,
        Some(SyncTarget::File),
        #[cfg(unix)]
        Some(SyncTarget::Directory),
    ] {
        let (f, answer) = fixture().await;
        FAIL_SYNC.set(fault);
        let replaced = fault != Some(SyncTarget::File);
        let (result, (), (), ()) = timeout(LIMIT, async {
            tokio::join!(
                f.dm.connect_until(NODE, Instant::now() + LIMIT),
                respond(&f.old, false),
                answer,
                async {
                    if replaced {
                        respond(&f.new, true).await;
                    }
                }
            )
        })
        .await
        .unwrap();
        let err = result.err().expect("negative CASE or persistence result");
        if replaced {
            assert!(err.is::<ConnectBusy>(), "{err:#}");
        } else {
            assert!(err.is::<std::io::Error>());
            assert_eq!(
                f.new.try_recv(&mut [0; 1]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(OPEN_ATTEMPTS.get(), 1);
        assert_route(&f, replaced);
    }
}

#[tokio::test]
async fn automatic_discovery_rechecks_disk_after_case_fails() {
    for data in [b"not-json".as_slice(), b"[]"] {
        let (f, answer) = fixture().await;
        let (result, (), ()) = timeout(LIMIT, async {
            tokio::join!(
                f.dm.connect_until(NODE, Instant::now() + LIMIT),
                respond(&f.old, false),
                async {
                    answer.await;
                    fs::write(&f.path, data).unwrap();
                }
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(fs::read(&f.path).unwrap(), data);
        assert_eq!(
            f.dm.get_device(NODE).unwrap().unwrap().address,
            f.old.local_addr().unwrap().to_string()
        );
        assert_eq!(
            f.new.try_recv(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn unknown_peer_field_blocks_explicit_and_automatic_rediscovery() {
    for automatic in [false, true] {
        let (f, answer) = fixture().await;
        let before = f.dm.list_devices().unwrap();
        let mut changed = serde_json::to_value(&before).unwrap();
        changed[1]["future"] = serde_json::json!({"v": 2});
        let bytes = serde_json::to_vec(&changed).unwrap();
        let lookup = async {
            answer.await;
            fs::write(&f.path, &bytes).unwrap();
        };
        let request = async {
            if automatic {
                f.dm.connect_until(NODE, Instant::now() + LIMIT)
                    .await
                    .map(drop)
            } else {
                f.dm.discover_device(NODE, LIMIT).await.map(drop)
            }
        };
        let (result, (), ()) = timeout(LIMIT, async {
            tokio::join!(request, lookup, async {
                if automatic {
                    respond(&f.old, false).await;
                }
            })
        })
        .await
        .unwrap();
        assert!(result.unwrap_err().is::<serde_json::Error>());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(f.dm.list_devices().unwrap(), before);
        assert_eq!(fs::read(&f.path).unwrap(), bytes);
        assert_eq!(
            f.new.try_recv(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn explicit_discovery_refuses_peer_drift_even_with_unchanged_membership() {
    let (f, answer) = fixture().await;
    let mut changed = f.dm.list_devices().unwrap();
    changed[1].sii_ms = Some(999);
    let bytes = serde_json::to_vec(&changed).unwrap();
    fs::write(&f.path, &bytes).unwrap();
    let (result, ()) = tokio::join!(f.dm.discover_device(NODE, LIMIT), answer);
    assert!(result.is_err());
    assert_eq!(fs::read(&f.path).unwrap(), bytes);
    assert_eq!(OPEN_ATTEMPTS.get(), 0);
    assert_eq!(f.dm.get_device(8).unwrap().unwrap().sii_ms, None);
}

#[cfg(unix)]
#[tokio::test]
async fn explicit_discovery_rejects_replaced_links_without_modifying_either_entry() {
    for hard_link in [false, true] {
        let (f, answer) = fixture().await;
        let original = f.path.with_extension("original");
        fs::rename(&f.path, &original).unwrap();
        let before = fs::read(&original).unwrap();
        if hard_link {
            fs::hard_link(&original, &f.path).unwrap();
        } else {
            std::os::unix::fs::symlink(&original, &f.path).unwrap();
        }
        let (result, ()) = tokio::join!(f.dm.discover_device(NODE, LIMIT), answer);
        assert!(result.is_err());
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(fs::read(&f.path).unwrap(), before);
        assert_eq!(fs::read(&original).unwrap(), before);
    }
}

#[tokio::test]
async fn busy_and_expired_deadline_do_not_rediscover() {
    let (f, answer) = fixture().await;
    let expired =
        f.dm.connect_until(NODE, Instant::now())
            .await
            .err()
            .unwrap();
    assert!(expired.is::<ConnectDeadline>());
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(
            f.dm.connect_until(NODE, Instant::now() + LIMIT),
            respond(&f.old, true)
        )
    })
    .await
    .unwrap();
    assert!(result.err().unwrap().is::<ConnectBusy>());
    assert!(timeout(Duration::ZERO, answer).await.is_err());
    assert_eq!(OPEN_ATTEMPTS.get(), 0);
    assert_route(&f, false);
}

const PAIRING_CODE: &str = "0251-520-0076";

async fn assert_preflight_rejects(
    start: impl AsyncFn(&Fixture, &str) -> Result<controller::Connection>,
) {
    let (mut f, answer) = fixture().await;
    let reject = async |f: &Fixture, name: &str, cause: &str| {
        let bytes = fs::read(&f.path).unwrap();
        let before = f.dm.list_devices().unwrap();
        OPEN_ATTEMPTS.set(0);
        let err = timeout(Duration::ZERO, start(f, name))
            .await
            .expect("preflight must fail without awaiting network I/O")
            .err()
            .expect("unexpected commissioning success");
        assert_eq!(
            err.to_string(),
            "checking device registry before commissioning"
        );
        assert!(err.root_cause().to_string().contains(cause), "{err:#}");
        assert_eq!(
            f.new.try_recv(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(fs::read(&f.path).unwrap(), bytes);
        assert_eq!(f.dm.list_devices().unwrap(), before);
    };

    f.dm.rename_device(8, "").unwrap();
    reject(&f, "", "already in use").await;
    #[cfg(unix)]
    {
        let link = f.path.with_extension("link");
        fs::hard_link(&f.path, &link).unwrap();
        reject(&f, "new", "shared device registry").await;
        fs::remove_file(link).unwrap();
    }

    fs::write(&f.path, b"[]").unwrap();
    reject(&f, "new", "changed since last load").await;

    // A new manager observing no file must distinguish that from an empty file.
    fs::rename(&f.path, f.path.with_extension("previous")).unwrap();
    let empty = device::DeviceRegistry::load(f.path.to_str().unwrap()).unwrap();
    f.dm.registry = std::sync::Mutex::new(empty);
    fs::write(&f.path, b"[]").unwrap();
    reject(&f, "new", "appeared since load").await;
    assert!(timeout(Duration::ZERO, answer).await.is_err());
}

#[tokio::test]
async fn commissioning_preflight_before_udp() {
    assert_preflight_rejects(async |f, name| {
        let address = f.new.local_addr().unwrap().to_string();
        f.dm.commission(&address, 123456, 9, name).await
    })
    .await;
}

#[tokio::test]
async fn commissioning_preflight_before_mdns() {
    assert_preflight_rejects(async |f, name| {
        f.dm.commission_with_code(PAIRING_CODE, 9, name).await
    })
    .await;
}

#[cfg(feature = "ble")]
#[tokio::test]
async fn commissioning_preflight_before_ble_scan() {
    // The test-only BLE backend cannot start a scan outside its task-local scenario.
    use crate::commission::NetworkCreds;
    assert_preflight_rejects(async |f, name| {
        f.dm.commission_ble_with_code(PAIRING_CODE, 9, name, NetworkCreds::AlreadyOnNetwork)
            .await
    })
    .await;
}

#[tokio::test]
async fn commissioning_preflight_rechecks_after_mdns_and_before_ip_retry() {
    for after_first_attempt in [false, true] {
        let (mut f, _) = fixture().await;
        let info = onboarding::decode_manual_pairing_code(PAIRING_CODE).unwrap();
        // Both advertised addresses map to the same loopback listener.
        let (mdns, answer) = mdns2::isolated_service(mdns2::ServiceRegistration {
            service_type: "_matterc._udp.local".into(),
            instance_name: "test".into(),
            port: f.new.local_addr().unwrap().port(),
            hostname: "test.local".into(),
            txt_records: vec![("D".into(), info.discriminator.to_string())],
            ttl: 60,
            subtypes: vec![],
            ips_v4: None,
            ips_v6: Some(vec![std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped()]),
        });
        f.dm.mdns = mdns;
        let before = f.dm.list_devices().unwrap();
        let (result, ()) = timeout(LIMIT, async {
            tokio::join!(
                // Reusing the same node's own name is valid.
                f.dm.commission_with_code(PAIRING_CODE, NODE, "target"),
                async {
                    answer.await;
                    if after_first_attempt {
                        respond_to(&f.new, ProtocolMessageHeader::OPCODE_PBKDF_REQ, false).await;
                    }
                    fs::write(&f.path, b"[]").unwrap();
                }
            )
        })
        .await
        .expect("no PASE attempt after registry drift");
        let err = result.err().expect("registry drift");
        assert_eq!(
            err.to_string(),
            "checking device registry before commissioning"
        );
        assert!(err
            .root_cause()
            .to_string()
            .contains("changed since last load"));
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(fs::read(&f.path).unwrap(), b"[]");
        assert_eq!(f.dm.list_devices().unwrap(), before);
    }
}

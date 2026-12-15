use super::Device;
use anyhow::{Context, Result};
use std::future::Future;

/// Only a controller error can advance to another advertised address.
/// Once commissioned, a local registry failure must reach the caller unchanged.
pub(crate) async fn commission_discovered<C, F: Future<Output = Result<C>>>(
    mut device: Device,
    addresses: impl IntoIterator<Item = String>,
    discriminator: u16,
    preflight: impl Fn() -> Result<()>,
    mut commission: impl FnMut(String, crate::mrp::MrpParameters) -> F,
    register: impl FnOnce(Device) -> Result<()>,
) -> Result<C> {
    let mut addresses = addresses.into_iter();
    device.address = addresses.next().with_context(|| {
        format!("discovered device with discriminator {discriminator} but no IPs returned")
    })?;
    let connection = loop {
        // Discovery and earlier attempts may have awaited I/O. A local
        // preflight error must not be retried as a controller error.
        preflight()?;
        match commission(device.address.clone(), device.mrp_params()).await {
            Ok(connection) => break connection,
            Err(error) => {
                log::debug!("Commission attempt at {} failed: {}", device.address, error);
                let Some(next) = addresses.next() else {
                    return Err(error).context(format!(
                        "commissioning failed on all IPs for discriminator {discriminator}"
                    ));
                };
                device.address = next;
            }
        }
    };
    register(device)?;
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devman::{device::DeviceRegistry, DurabilityUnconfirmed};
    use crate::util::fileutil::{SyncTarget, FAIL_SYNC};
    use std::{fs, io};

    fn device() -> Device {
        Device {
            name: "test".into(),
            node_id: 1,
            sii_ms: Some(5000),
            sai_ms: Some(300),
            sat_ms: Some(4000),
            ..Device::default()
        }
    }

    fn addresses() -> [String; 2] {
        ["127.0.0.1:5540".into(), "[fe80::1%7]:5540".into()]
    }

    #[tokio::test]
    async fn no_addresses_never_starts_commissioning() {
        let err = commission_discovered::<(), _>(
            device(),
            [],
            1,
            || panic!("unexpected preflight"),
            |_, _| async { panic!("unexpected network attempt") },
            |_| panic!("unexpected registration"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no IPs returned"));
    }

    #[test]
    fn commissioning_by_code_returns_a_send_future() {
        use crate::devman::DeviceManager;
        fn check<'a, F: Future + Send>(_: fn(&'a DeviceManager, &'a str, u64, &'a str) -> F) {}
        check(DeviceManager::commission_with_code);
    }

    #[tokio::test]
    async fn only_register_the_successful_address_or_return_the_last_network_error() {
        for success in [Some(1), Some(2), None] {
            let mut attempts = 0;
            let mut saved = Vec::new();
            let result = commission_discovered(
                device(),
                addresses(),
                1,
                || Ok(()),
                |address, mrp| {
                    attempts += 1;
                    assert_eq!(address, addresses()[attempts - 1]);
                    assert_eq!(mrp, device().mrp_params());
                    let number = attempts;
                    async move {
                        anyhow::ensure!(Some(number) == success, "network attempt {number}");
                        Ok(number)
                    }
                },
                |record| {
                    saved.push(record);
                    Ok(())
                },
            )
            .await;

            assert_eq!(attempts, success.unwrap_or(2));
            if let Some(index) = success {
                assert_eq!(result.unwrap(), index);
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].address, addresses()[index - 1]);
                assert_eq!(saved[0].mrp_params(), device().mrp_params());
            } else {
                assert_eq!(
                    result.unwrap_err().root_cause().to_string(),
                    "network attempt 2"
                );
                assert!(saved.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn registry_failure_never_commissions_the_next_ip() {
        let dir = std::env::temp_dir().join(format!("matc-registration-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for (case, fault, replaced) in [
            #[cfg(unix)]
            ("directory", Some(SyncTarget::Directory), true),
            ("file", Some(SyncTarget::File), false),
            ("conflict", None, false),
            ("changed", None, false),
        ] {
            let path = dir.join(case);
            let path = path.to_str().unwrap();
            let mut registry = DeviceRegistry::load(path).unwrap();
            registry
                .add(Device {
                    node_id: 2,
                    name: if case == "conflict" { "test" } else { "other" }.into(),
                    ..Device::default()
                })
                .unwrap();

            let mut attempts = 0;
            let mut registrations = 0;
            let err = commission_discovered(
                device(),
                addresses(),
                1,
                || Ok(()),
                |_, _| {
                    attempts += 1;
                    let number = attempts;
                    async move {
                        anyhow::ensure!(number == 1, "unexpected second attempt");
                        if case == "changed" {
                            fs::write(path, b"[]")?;
                        }
                        Ok(())
                    }
                },
                |record| {
                    registrations += 1;
                    FAIL_SYNC.set(fault);
                    registry.add(record)
                },
            )
            .await
            .unwrap_err();

            assert_eq!((attempts, registrations), (1, 1), "{case}");
            assert_eq!(err.is::<DurabilityUnconfirmed>(), replaced);
            assert_eq!(err.is::<io::Error>(), fault.is_some());
            if case == "changed" {
                assert!(err.to_string().contains("changed since last load"));
                assert_eq!(fs::read(path).unwrap(), b"[]");
                assert!(registry.get(1).is_none());
                assert!(registry.get(2).is_some());
                continue;
            }
            if case == "conflict" {
                assert!(err.to_string().contains("already in use"));
            }
            let reopened = DeviceRegistry::load(path).unwrap();
            assert!(reopened.get(2).is_some());
            assert_eq!(reopened.get(1).is_some(), replaced);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

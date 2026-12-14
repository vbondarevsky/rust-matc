#[path = "../examples/support/manager.rs"]
mod manager;

use matc::{certmanager::FileCertManager, devman::ManagerConfig};
use std::fs;
use std::io::ErrorKind;
use std::net::UdpSocket;

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "matc-examples-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn defaults() -> ManagerConfig {
    ManagerConfig {
        fabric_id: 1,
        controller_id: 2,
        local_address: "127.0.0.1:0".into(),
    }
}

#[tokio::test]
async fn first_run_requires_a_new_directory() {
    let dir = Fixture::new();
    let path = dir.0.join("data");
    let base = path.to_str().unwrap();
    let hint = manager::open(base, None).await.err().unwrap();
    assert!(hint.to_string().contains("--run init"));
    assert!(!path.exists());

    // Stop startup at UDP bind, after saving defaults but before mDNS.
    let port = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = defaults();
    config.local_address = port.local_addr().unwrap().to_string();
    let err = manager::open(base, Some(config.clone()))
        .await
        .err()
        .unwrap();
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().kind(),
        ErrorKind::AddrInUse
    );

    // Loading an existing manager must use the saved address, not the new defaults.
    for mode in [None, Some(defaults())] {
        let err = manager::open(base, mode).await.err().unwrap();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            ErrorKind::AddrInUse
        );
        assert!(!err.to_string().contains("--run init"));
    }
    assert!(manager::initialize(base, defaults()).await.is_err());
    assert_eq!(
        fs::read(path.join("config.json")).unwrap(),
        serde_json::to_vec_pretty(&config).unwrap()
    );
}

#[tokio::test]
async fn existing_empty_or_invalid_directory_is_not_first_run() {
    let dir = Fixture::new();
    let path = dir.0.join("config.json");
    for mode in [None, Some(defaults())] {
        let err = manager::open(dir.path(), mode).await.err().unwrap();
        assert!(!err.to_string().contains("--run init"));
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }
    fs::write(&path, b"{").unwrap();
    for mode in [None, Some(defaults())] {
        let err = manager::open(dir.path(), mode).await.err().unwrap();
        assert!(err.is::<serde_json::Error>());
        assert!(!err.to_string().contains("--run init"));
        assert_eq!(fs::read(&path).unwrap(), b"{");
    }
}

#[tokio::test]
async fn corrupt_registry_preserves_config_and_load_error() {
    let dir = Fixture::new();
    let saved = ManagerConfig {
        fabric_id: 99,
        ..defaults()
    };
    let bytes = serde_json::to_vec(&saved).unwrap();
    let path = dir.0.join("config.json");
    fs::write(&path, &bytes).unwrap();
    FileCertManager::new(saved.fabric_id, dir.0.join("pem").to_str().unwrap())
        .bootstrap()
        .unwrap();

    let registry = dir.0.join("devices.json");
    for data in [b"[".as_slice(), b"\xff"] {
        fs::write(&registry, data).unwrap();
        for mode in [None, Some(defaults())] {
            let err = manager::open(dir.path(), mode).await.err().unwrap();
            assert!(!err.to_string().contains("--run init"));
            if data == b"[" {
                assert!(err.is::<serde_json::Error>());
            } else {
                assert_eq!(
                    err.downcast_ref::<std::io::Error>().unwrap().kind(),
                    ErrorKind::InvalidData
                );
            }
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(fs::read(&registry).unwrap(), data);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn access_errors_and_symlinks_do_not_trigger_setup() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = Fixture::new();
    let link = dir.0.join("link");
    let target = dir.0.join("target");
    symlink(&target, &link).unwrap();
    for mode in [None, Some(defaults())] {
        let err = manager::open(link.to_str().unwrap(), mode)
            .await
            .err()
            .unwrap();
        assert!(!err.to_string().contains("--run init"));
        assert!(!target.exists());
    }
    fs::create_dir(&target).unwrap();
    for mode in [None, Some(defaults())] {
        let err = manager::open(&format!("{}/", link.display()), mode)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("symlink"));
    }
    let path = target.join("config.json");
    fs::write(&path, b"{").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let read = fs::read(&path);
    for mode in [None, Some(defaults())] {
        let err = manager::open(target.to_str().unwrap(), mode)
            .await
            .err()
            .unwrap();
        assert!(!err.to_string().contains("--run init"));
        if read.is_err() {
            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().kind(),
                ErrorKind::PermissionDenied
            );
        } else {
            // Privileged processes may still read mode 000.
            assert!(err.is::<serde_json::Error>());
        }
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read(path).unwrap(), b"{");
}

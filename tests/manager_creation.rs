use matc::devman::{DeviceManager, ManagerConfig};
use std::fs;
use std::io::ErrorKind;
use std::net::UdpSocket;

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "matc-test-{}-{}",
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

fn config(id: u64, port: &UdpSocket) -> ManagerConfig {
    // Fail at transport startup, after persistence but before mDNS or commissioning.
    ManagerConfig {
        fabric_id: id,
        controller_id: id + 1,
        local_address: port.local_addr().unwrap().to_string(),
    }
}

async fn attempt(path: &str, config: ManagerConfig) -> ErrorKind {
    let error = DeviceManager::create(path, config)
        .await
        .err()
        .expect("occupied port");
    error.downcast_ref::<std::io::Error>().unwrap().kind()
}

#[tokio::test]
async fn initialize_new_or_prepared_empty_directory_only_once() {
    let port = UdpSocket::bind("127.0.0.1:0").unwrap();
    let root = Fixture::new();
    for dir in [root.0.join("nested/new"), root.0.join("prepared")] {
        if dir.ends_with("prepared") {
            fs::create_dir(&dir).unwrap();
        }
        let base = dir.to_str().unwrap();
        let initial = config(7, &port);
        assert_eq!(attempt(base, initial.clone()).await, ErrorKind::AddrInUse);
        let path = dir.join("config.json");
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes, serde_json::to_vec_pretty(&initial).unwrap());
        assert!(dir.join("pem/metadata.json").is_file());
        assert_eq!(
            attempt(base, config(8, &port)).await,
            ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn partial_and_unrelated_state_survives_initialization_attempts() {
    let port = UdpSocket::bind("127.0.0.1:0").unwrap();
    for name in ["config.json", "devices.json", "pem", "unrelated"] {
        let dir = Fixture::new();
        let path = dir.0.join(name);
        let sentinel = if name == "pem" {
            fs::create_dir(&path).unwrap();
            path.join("keep")
        } else {
            path
        };
        fs::write(&sentinel, b"preserve").unwrap();
        let error = attempt(dir.path(), config(1, &port)).await;
        assert_eq!(fs::read(&sentinel).unwrap(), b"preserve", "{name}");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1, "{name}");
        assert_eq!(error, ErrorKind::AlreadyExists, "{name}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_are_not_empty_directories() {
    use std::os::unix::fs::symlink;

    let port = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dir = Fixture::new();
    let target = dir.0.join("target");
    fs::create_dir(&target).unwrap();
    let link = dir.0.join("link");
    symlink(&target, &link).unwrap();
    for path in [link.display().to_string(), format!("{}/", link.display())] {
        assert!(DeviceManager::create(&path, config(1, &port))
            .await
            .is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    let config_file = target.join("config.json");
    symlink("missing", &config_file).unwrap();
    assert_eq!(
        attempt(target.to_str().unwrap(), config(2, &port)).await,
        ErrorKind::AlreadyExists
    );
    assert!(config_file.is_symlink());
    assert!(!target.join("pem").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_creators_leave_only_the_winners_configuration() {
    let port = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dir = Fixture::new();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let start = |id| {
        let barrier = barrier.clone();
        let base = dir.path().to_owned();
        let config = config(id, &port);
        tokio::spawn(async move {
            barrier.wait().await;
            attempt(&base, config).await
        })
    };
    let (a, b) = tokio::join!(start(11), start(22));
    let winner = match (a.unwrap(), b.unwrap()) {
        (ErrorKind::AddrInUse, ErrorKind::AlreadyExists) => 11,
        (ErrorKind::AlreadyExists, ErrorKind::AddrInUse) => 22,
        errors => panic!("unexpected results: {errors:?}"),
    };
    let bytes = fs::read(dir.0.join("config.json")).unwrap();
    assert_eq!(
        bytes,
        serde_json::to_vec_pretty(&config(winner, &port)).unwrap()
    );
    assert!(dir.0.join(format!("pem/{}-cert.pem", winner + 1)).is_file());
}

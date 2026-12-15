use crate::util::fileutil::{write_atomically, DurabilityUnconfirmed};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub node_id: u64,
    pub address: String,
    pub name: String,
    /// MRP idle interval advertised by the device (SII, milliseconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sii_ms: Option<u32>,
    /// MRP active interval advertised by the device (SAI, milliseconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sai_ms: Option<u32>,
    /// MRP active threshold advertised by the device (SAT, milliseconds)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sat_ms: Option<u32>,
}

impl Device {
    /// MRP timing parameters from the stored SII/SAI/SAT values,
    /// with spec defaults for missing ones.
    pub fn mrp_params(&self) -> crate::mrp::MrpParameters {
        crate::mrp::MrpParameters::from_txt_ms(self.sii_ms, self.sai_ms, self.sat_ms)
    }
}

pub(crate) struct DeviceRegistry {
    path: String,
    devices: Vec<Device>,
    file_present: bool,
}

// NotFound also covers a missing parent directory or a dangling symlink.
// Only the registry file itself may be absent before the first registration.
fn missing_registry_file(path: &str) -> bool {
    let path = std::path::Path::new(path);
    path.parent()
        .is_some_and(|dir| dir.as_os_str().is_empty() || dir.is_dir())
        && matches!(path.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
}

impl DeviceRegistry {
    pub fn load(path: &str) -> Result<Self> {
        let (devices, file_present) = match std::fs::read_to_string(path) {
            Ok(data) => (
                serde_json::from_str(&data).context("parsing devices.json")?,
                true,
            ),
            Err(e) if e.kind() == ErrorKind::NotFound && missing_registry_file(path) => {
                (Vec::new(), false)
            }
            Err(e) => return Err(e).with_context(|| format!("reading devices from {path}")),
        };
        Ok(Self {
            path: path.to_owned(),
            devices,
            file_present,
        })
    }

    // Check under the manager's registry mutex, including immediately before save.
    // This detects stale snapshots, not races with another process during save.
    fn check_snapshot(&self) -> Result<()> {
        let path = std::path::Path::new(&self.path);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            anyhow::ensure!(
                parent.symlink_metadata()?.is_dir(),
                "invalid registry directory"
            );
        }
        // An absent registry is distinct from an existing empty array.
        if !self.file_present {
            return match path.symlink_metadata() {
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
                Ok(_) => Err(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    "device registry appeared since load",
                )
                .into()),
            };
        }
        let entry = path.symlink_metadata()?;
        anyhow::ensure!(entry.is_file(), "not a regular device registry");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            anyhow::ensure!(entry.nlink() == 1, "shared device registry");
        }
        let disk = Self::load(&self.path)?;
        anyhow::ensure!(
            disk.file_present && disk.devices == self.devices,
            "device registry changed since last load or save"
        );
        Ok(())
    }

    fn change(&mut self, edit: impl FnOnce(&mut Vec<Device>)) -> Result<()> {
        let mut candidate = self.devices.clone();
        edit(&mut candidate);
        let data = serde_json::to_vec_pretty(&candidate)?;
        self.check_snapshot()?;
        let result = write_atomically(&self.path, &data)
            .with_context(|| format!("writing devices to {}", self.path));

        // A failed directory sync still leaves the replacement visible to readers.
        let replaced = match &result {
            Ok(()) => true,
            Err(err) => err.is::<DurabilityUnconfirmed>(),
        };
        if replaced {
            self.devices = candidate;
            self.file_present = true;
        }
        result
    }

    fn update_device(&mut self, node_id: u64, edit: impl FnOnce(&mut Device)) -> Result<()> {
        let pos = self
            .devices
            .iter()
            .position(|d| d.node_id == node_id)
            .with_context(|| format!("device {node_id} not found"))?;
        self.change(|devices| edit(&mut devices[pos]))
    }

    fn check_name(&self, node_id: u64, name: &str) -> Result<()> {
        if let Some(existing) = self.get_by_name(name) {
            anyhow::ensure!(
                existing.node_id == node_id,
                "device name '{name}' already in use by node {}",
                existing.node_id
            );
        }
        Ok(())
    }

    pub(super) fn check_registration(&self, node_id: u64, name: &str) -> Result<()> {
        self.check_name(node_id, name)?;
        self.check_snapshot()
    }

    pub fn add(&mut self, device: Device) -> Result<()> {
        self.check_name(device.node_id, &device.name)?;
        self.change(|devices| {
            if let Some(existing) = devices.iter_mut().find(|d| d.node_id == device.node_id) {
                *existing = device;
            } else {
                devices.push(device);
            }
        })
    }

    pub fn remove(&mut self, node_id: u64) -> Result<()> {
        self.change(|devices| devices.retain(|d| d.node_id != node_id))
    }

    pub fn get(&self, node_id: u64) -> Option<&Device> {
        self.devices.iter().find(|d| d.node_id == node_id)
    }

    pub fn get_by_name(&self, name: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.name == name)
    }

    pub fn list(&self) -> &[Device] {
        &self.devices
    }

    pub fn update_address(&mut self, node_id: u64, address: &str) -> Result<()> {
        self.update_device(node_id, |dev| dev.address = address.to_owned())
    }

    pub fn update_operational(
        &mut self,
        node_id: u64,
        address: &str,
        sii_ms: Option<u32>,
        sai_ms: Option<u32>,
        sat_ms: Option<u32>,
    ) -> Result<()> {
        self.update_device(node_id, |dev| {
            dev.address = address.to_owned();
            dev.sii_ms = sii_ms;
            dev.sai_ms = sai_ms;
            dev.sat_ms = sat_ms;
        })
    }

    pub fn rename(&mut self, node_id: u64, name: &str) -> Result<()> {
        self.check_name(node_id, name)?;
        self.update_device(node_id, |dev| dev.name = name.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_path(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("matc_test_{}", name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        println!("Using test directory: {:?}", dir);
        dir.join("devices.json").to_str().unwrap().to_owned()
    }

    #[test]
    fn registry_round_trip() {
        let path = test_path("reg_rt");

        let mut reg = DeviceRegistry::load(&path).unwrap();
        assert!(reg.list().is_empty());

        reg.add(Device {
            node_id: 1,
            address: "1.2.3.4:5540".into(),
            name: "light".into(),
            ..Default::default()
        })
        .unwrap();
        reg.add(Device {
            node_id: 2,
            address: "1.2.3.5:5540".into(),
            name: "switch".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(reg.list().len(), 2);

        // reload from disk
        let reg2 = DeviceRegistry::load(&path).unwrap();
        assert_eq!(reg2.list().len(), 2);
        assert_eq!(reg2.get(1).unwrap().name, "light");
        assert_eq!(reg2.get_by_name("switch").unwrap().node_id, 2);
    }

    fn saved_registry(path: &str) -> DeviceRegistry {
        let mut registry = DeviceRegistry::load(path).unwrap();
        registry
            .add(Device {
                node_id: 1,
                name: "before".into(),
                ..Device::default()
            })
            .unwrap();
        registry
    }

    #[cfg(unix)]
    #[test]
    fn registry_is_private_on_creation_and_replacement() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_path("reg_private");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let mut registry = saved_registry(&path);
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        registry.rename(1, "lamp").unwrap();
        assert_eq!(mode(), 0o600);
        assert_eq!(
            DeviceRegistry::load(&path).unwrap().get(1).unwrap().name,
            "lamp"
        );
    }

    #[test]
    fn missing_registry_stays_absent_and_legacy_records_still_load() {
        let path = test_path("reg_load");
        assert!(DeviceRegistry::load(&path).unwrap().list().is_empty());
        assert!(!std::path::Path::new(&path).exists());

        let data = br#"[{"node_id":1,"name":"lamp","address":"[::1]:5540"}]"#;
        std::fs::write(&path, data).unwrap();
        let registry = DeviceRegistry::load(&path).unwrap();
        let device = registry.get_by_name("lamp").unwrap();
        assert_eq!(device.node_id, 1);
        assert_eq!(
            (device.sii_ms, device.sai_ms, device.sat_ms),
            (None, None, None)
        );
        assert_eq!(std::fs::read(path).unwrap(), data);
    }

    #[test]
    fn unknown_fields_reject_initial_load_without_rewriting() {
        let path = test_path("reg_unknown_load");
        let bytes = br#"[{"node_id":1,"name":"lamp","address":"[::1]:5540","future":{"v":2}}]"#;
        std::fs::write(&path, bytes).unwrap();
        let err = DeviceRegistry::load(&path)
            .err()
            .expect("unsupported field");
        assert!(err.is::<serde_json::Error>());
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn unknown_peer_fields_block_every_registry_mutation() {
        use crate::util::fileutil::OPEN_ATTEMPTS;

        let path = test_path("reg_unknown_change");
        let mut registry = saved_registry(&path);
        registry.add(device(2, "peer")).unwrap();
        let before = registry.list().to_vec();
        let mut future = serde_json::to_value(&before).unwrap();
        future[1]["future"] = serde_json::json!({"v": 2});
        let bytes = serde_json::to_vec(&future).unwrap();
        std::fs::write(&path, &bytes).unwrap();

        OPEN_ATTEMPTS.set(0);
        for result in [
            registry.add(device(3, "new")),
            registry.add(device(1, "replacement")),
            registry.rename(1, "renamed"),
            registry.update_address(1, "other"),
            registry.update_operational(1, "other", Some(500), None, None),
            registry.remove(1),
        ] {
            assert!(result.unwrap_err().is::<serde_json::Error>());
        }
        assert_eq!(OPEN_ATTEMPTS.get(), 0);
        assert_eq!(registry.list(), before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn registry_detects_external_creation_removal_and_known_field_changes() {
        let path = test_path("reg_changed_snapshot");
        let mut registry = DeviceRegistry::load(&path).unwrap();
        std::fs::write(&path, b"[]").unwrap();
        assert!(registry.add(device(1, "new")).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
        let mut registry = DeviceRegistry::load(&path).unwrap();
        registry.add(device(1, "new")).unwrap();
        let saved = std::fs::read(&path).unwrap();
        let external = serde_json::to_vec(&[device(1, "different")]).unwrap();
        std::fs::write(&path, &external).unwrap();
        assert!(registry.remove(1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), external);
        assert_eq!(registry.get(1).unwrap().name, "new");
        std::fs::write(&path, saved).unwrap();
        registry.remove(1).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(registry.add(device(2, "other")).is_err());
        assert!(!std::path::Path::new(&path).exists());
        assert!(registry.list().is_empty());
    }

    #[test]
    fn invalid_registry_contents_are_not_an_empty_registry() {
        let path = test_path("reg_invalid");
        for data in [b"".as_slice(), b"[{", b"\xff"] {
            std::fs::write(&path, data).unwrap();
            let err = DeviceRegistry::load(&path).err().expect("invalid data");
            if data == b"\xff" {
                assert_eq!(
                    err.downcast_ref::<std::io::Error>().unwrap().kind(),
                    std::io::ErrorKind::InvalidData
                );
            } else {
                assert!(err.is::<serde_json::Error>());
            }
            assert_eq!(std::fs::read(&path).unwrap(), data);
        }
    }

    #[test]
    fn missing_parent_is_not_a_missing_registry_file() {
        let path = test_path("reg_no_parent");
        let nested = format!("{path}/devices.json");
        let err = DeviceRegistry::load(&nested).err().expect("missing parent");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_registry_is_not_an_empty_registry() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_path("reg_unreadable");
        let original = saved_registry(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let read = std::fs::read(&path);
        let result = DeviceRegistry::load(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        match read {
            // Privileged test processes may still read mode 000.
            Ok(_) => assert_registry(&path, &result.unwrap(), original.list()),
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                let err = result.err().expect("permission denied");
                assert_eq!(
                    err.downcast_ref::<std::io::Error>().unwrap().kind(),
                    error.kind()
                );
            }
        }
    }

    #[test]
    fn directory_is_not_an_empty_registry() {
        let path = test_path("reg_directory");
        std::fs::create_dir(&path).unwrap();
        let err = DeviceRegistry::load(&path).err().expect("directory");
        assert!(err.is::<std::io::Error>());
        assert!(err.to_string().contains(&path));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_is_not_a_missing_registry() {
        let path = test_path("reg_dangling");
        std::os::unix::fs::symlink("missing.json", &path).unwrap();
        let err = DeviceRegistry::load(&path).err().expect("dangling link");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    fn device(node_id: u64, name: &str) -> Device {
        Device {
            node_id,
            name: name.into(),
            ..Device::default()
        }
    }

    fn assert_registry(path: &str, live: &DeviceRegistry, expected: &[Device]) {
        let reopened = DeviceRegistry::load(path).unwrap();
        let expected = serde_json::to_value(expected).unwrap();
        assert_eq!(serde_json::to_value(live.list()).unwrap(), expected, "live");
        assert_eq!(
            serde_json::to_value(reopened.list()).unwrap(),
            expected,
            "disk"
        );
    }

    fn check_change(
        case: &str,
        change: impl Fn(&mut DeviceRegistry) -> Result<()>,
        after: &[Device],
    ) {
        use crate::util::fileutil::{SyncTarget, FAIL_SYNC};

        for (stage, fault, replaced) in [
            ("success", None, true),
            ("file", Some(SyncTarget::File), false),
            #[cfg(unix)]
            ("directory", Some(SyncTarget::Directory), true),
        ] {
            let path = test_path(&format!("reg_{case}_{stage}"));
            let mut registry = DeviceRegistry::load(&path).unwrap();
            let mut expected = vec![device(2, "other"), device(1, "before")];
            for record in &expected {
                registry.add(record.clone()).unwrap();
            }
            let old = std::fs::read(&path).unwrap();

            FAIL_SYNC.set(fault);
            let result = change(&mut registry);
            if fault.is_some() {
                let err = result.unwrap_err();
                assert!(err.is::<std::io::Error>());
                assert_eq!(err.is::<crate::devman::DurabilityUnconfirmed>(), replaced);
            } else {
                result.unwrap();
            }
            if !replaced {
                assert_eq!(std::fs::read(&path).unwrap(), old);
            }
            let dir = std::path::Path::new(&path).parent().unwrap();
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);

            if replaced {
                expected.truncate(1);
                expected.extend_from_slice(after);
            }
            assert_registry(&path, &registry, &expected);

            // A later save must neither resurrect a rejected change nor undo a replacement.
            registry.rename(2, "updated").unwrap();
            expected[0].name = "updated".into();
            assert_registry(&path, &registry, &expected);
        }
    }

    #[test]
    fn add_tracks_file_replacement() {
        check_change(
            "add",
            |r| r.add(device(3, "new")),
            &[device(1, "before"), device(3, "new")],
        );
    }

    #[test]
    fn replace_by_node_id_tracks_file_replacement() {
        check_change("replace", |r| r.add(device(1, "new")), &[device(1, "new")]);
    }

    #[test]
    fn remove_tracks_file_replacement() {
        check_change("remove", |r| r.remove(1), &[]);
    }

    #[test]
    fn update_address_tracks_file_replacement() {
        let mut updated = device(1, "before");
        updated.address = "[::1]:5540".into();
        check_change("address", |r| r.update_address(1, "[::1]:5540"), &[updated]);
    }

    #[test]
    fn operational_route_tracks_file_replacement() {
        let mut updated = device(1, "before");
        updated.address = "[::1]:5540".into();
        updated.sii_ms = Some(500);
        updated.sai_ms = Some(300);
        updated.sat_ms = Some(4000);
        check_change(
            "mrp",
            |r| r.update_operational(1, "[::1]:5540", Some(500), Some(300), Some(4000)),
            &[updated],
        );
    }

    #[test]
    fn rename_tracks_file_replacement() {
        check_change("rename", |r| r.rename(1, "after"), &[device(1, "after")]);
    }

    #[cfg(unix)]
    #[test]
    fn first_save_tracks_visible_file_even_if_directory_sync_fails() {
        use crate::util::fileutil::{SyncTarget, FAIL_SYNC};

        let path = test_path("reg_first_sync");
        let mut registry = DeviceRegistry::load(&path).unwrap();
        FAIL_SYNC.set(Some(SyncTarget::File));
        let err = registry.add(device(1, "failed")).unwrap_err();
        assert!(!err.is::<DurabilityUnconfirmed>());
        assert!(!std::path::Path::new(&path).exists());
        FAIL_SYNC.set(Some(SyncTarget::Directory));
        let err = registry.add(device(2, "visible")).unwrap_err();
        assert!(err.is::<DurabilityUnconfirmed>());
        registry.rename(2, "other").unwrap();
        assert_registry(&path, &registry, &[device(2, "other")]);
    }

    #[test]
    fn unexpected_directory_blocks_first_save_and_preserves_live_registry() {
        let path = test_path("reg_blocked");
        let mut registry = DeviceRegistry::load(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = registry.add(device(1, "lamp")).unwrap_err();
        assert!(err.is::<std::io::Error>());
        assert!(!err.is::<crate::devman::DurabilityUnconfirmed>());
        assert!(registry.list().is_empty());
        std::fs::remove_dir(&path).unwrap();
        registry.add(device(2, "other")).unwrap();
        assert_registry(&path, &registry, &[device(2, "other")]);
    }

    #[test]
    fn rejected_changes_do_not_write_or_modify_the_registry() {
        use crate::util::fileutil::{SyncTarget, FAIL_SYNC};

        let path = test_path("reg_rejected");
        let mut registry = saved_registry(&path);
        registry.add(device(2, "other")).unwrap();
        let before = registry.list().to_vec();

        FAIL_SYNC.set(Some(SyncTarget::File));
        assert!(registry.add(device(1, "other")).is_err());
        assert!(registry.rename(1, "other").is_err());
        assert!(registry.rename(3, "missing").is_err());
        assert!(registry.update_address(3, "missing").is_err());
        assert!(registry
            .update_operational(3, "missing", None, None, None)
            .is_err());
        assert!(FAIL_SYNC.take().is_some());
        assert_registry(&path, &registry, &before);
    }

    #[test]
    fn registry_replace_by_node_id() {
        let path = test_path("reg_replace");

        let mut reg = DeviceRegistry::load(&path).unwrap();
        reg.add(Device {
            node_id: 1,
            address: "1.2.3.4:5540".into(),
            name: "light".into(),
            ..Default::default()
        })
        .unwrap();
        reg.add(Device {
            node_id: 1,
            address: "1.2.3.5:5540".into(),
            name: "light2".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.get(1).unwrap().name, "light2");
    }

    #[test]
    fn registry_unique_names() {
        let path = test_path("reg_unique");

        let mut reg = DeviceRegistry::load(&path).unwrap();
        reg.add(Device {
            node_id: 1,
            address: "1.2.3.4:5540".into(),
            name: "light".into(),
            ..Default::default()
        })
        .unwrap();
        let err = reg.add(Device {
            node_id: 2,
            address: "1.2.3.5:5540".into(),
            name: "light".into(),
            ..Default::default()
        });
        assert!(err.is_err());
    }

    #[test]
    fn registry_rename_and_update_address() {
        let path = test_path("reg_rename");

        let mut reg = DeviceRegistry::load(&path).unwrap();
        reg.add(Device {
            node_id: 1,
            address: "1.2.3.4:5540".into(),
            name: "light".into(),
            ..Default::default()
        })
        .unwrap();
        reg.rename(1, "kitchen light").unwrap();
        assert_eq!(reg.get(1).unwrap().name, "kitchen light");

        reg.update_address(1, "10.0.0.1:5540").unwrap();
        assert_eq!(reg.get(1).unwrap().address, "10.0.0.1:5540");
    }

    #[test]
    fn registry_remove() {
        let path = test_path("reg_remove");

        let mut reg = DeviceRegistry::load(&path).unwrap();
        reg.add(Device {
            node_id: 1,
            address: "1.2.3.4:5540".into(),
            name: "light".into(),
            ..Default::default()
        })
        .unwrap();
        reg.remove(1).unwrap();
        assert!(reg.list().is_empty());
    }
}

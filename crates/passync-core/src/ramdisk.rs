use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_RAMDISK_VOLUME_NAME: &str = "PassyncRAM";
/// 32,768 sectors * 512 bytes = 16 MB in-memory RAM disk
pub const DEFAULT_RAMDISK_SECTORS: u64 = 32_768;

/// An ephemeral in-memory RAM disk on macOS (`ram://` via `hdiutil`).
/// Ensures that intermediate CSV exports/imports NEVER touch physical NAND / APFS SSD blocks.
/// Automatically overwrites all files with zeros and force-unmounts on `Drop`.
pub struct EphemeralRamDisk {
    device_node: String,
    mount_point: PathBuf,
    unmounted: bool,
}

impl EphemeralRamDisk {
    /// Mounts a fresh 16 MB HFS+ RAM disk at `/Volumes/<volume_name>` with `chmod 700` permissions.
    pub fn mount(volume_name: &str) -> Result<Self> {
        let ram_uri = format!("ram://{}", DEFAULT_RAMDISK_SECTORS);
        let attach_out = Command::new("hdiutil")
            .args(["attach", "-nomount", &ram_uri])
            .output()
            .context("Failed to execute `hdiutil attach -nomount`")?;

        if !attach_out.status.success() {
            let stderr = String::from_utf8_lossy(&attach_out.stderr);
            return Err(anyhow!("hdiutil attach failed: {}", stderr.trim()));
        }

        let device_node = String::from_utf8_lossy(&attach_out.stdout)
            .trim()
            .to_string();
        if device_node.is_empty() || !device_node.starts_with("/dev/disk") {
            return Err(anyhow!(
                "Unexpected device node returned by hdiutil: '{}'",
                device_node
            ));
        }

        let erase_out = Command::new("diskutil")
            .args(["erasevolume", "HFS+", volume_name, &device_node])
            .output()
            .context("Failed to execute `diskutil erasevolume`")?;

        if !erase_out.status.success() {
            let _ = Command::new("hdiutil")
                .args(["detach", "-force", &device_node])
                .output();
            let stderr = String::from_utf8_lossy(&erase_out.stderr);
            return Err(anyhow!("diskutil erasevolume failed: {}", stderr.trim()));
        }

        let mount_point = PathBuf::from("/Volumes").join(volume_name);
        if !mount_point.exists() {
            let _ = Command::new("hdiutil")
                .args(["detach", "-force", &device_node])
                .output();
            return Err(anyhow!(
                "RAM disk mounted on {} but {:?} does not exist",
                device_node,
                mount_point
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&mount_point, std::fs::Permissions::from_mode(0o700));
        }

        Ok(Self {
            device_node,
            mount_point,
            unmounted: false,
        })
    }

    pub fn mount_default() -> Result<Self> {
        Self::mount(DEFAULT_RAMDISK_VOLUME_NAME)
    }

    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    pub fn device_node(&self) -> &str {
        &self.device_node
    }

    pub fn apple_export_csv_path(&self) -> PathBuf {
        self.mount_point.join("apple_export.csv")
    }

    pub fn chrome_export_csv_path(&self) -> PathBuf {
        self.mount_point.join("chrome_export.csv")
    }

    pub fn apple_import_csv_path(&self) -> PathBuf {
        self.mount_point.join("import_to_apple.csv")
    }

    pub fn chrome_import_csv_path(&self) -> PathBuf {
        self.mount_point.join("import_to_chrome.csv")
    }

    /// Overwrites every file on the RAM disk with zero bytes in memory and unmounts the RAM device.
    pub fn zeroize_and_unmount(&mut self) -> Result<()> {
        if self.unmounted {
            return Ok(());
        }

        Self::zeroize_directory_contents(&self.mount_point);

        let out = Command::new("hdiutil")
            .args(["detach", "-force", &self.device_node])
            .output()
            .context("Failed to execute `hdiutil detach -force`")?;

        self.unmounted = true;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!(
                "Failed to detach RAM disk {}: {}",
                self.device_node,
                stderr.trim()
            ));
        }
        Ok(())
    }

    fn zeroize_directory_contents(dir: &Path) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Ok(meta) = std::fs::metadata(&path) {
                    let len = meta.len() as usize;
                    if len > 0 && len <= 64 * 1024 * 1024 {
                        let zeros = vec![0u8; len];
                        let _ = std::fs::write(&path, &zeros);
                    }
                }
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

impl Drop for EphemeralRamDisk {
    fn drop(&mut self) {
        let _ = self.zeroize_and_unmount();
    }
}

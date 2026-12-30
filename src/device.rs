use anyhow::anyhow;
use ocl::{Device as ClDevice, OclCoreError, Platform as ClPlatform, core};

const OPENCL_INSTALL_HINT: &str =
    "Make sure OpenCL and the appropriate GPU/CPU drivers are installed.";

/// A simple specifier for an OpenCl device _and_ platform!
pub struct Device {
    pub platform: ClPlatform,
    pub device: ClDevice,
}

fn format_platform_query_error(err: OclCoreError) -> anyhow::Error {
    match err {
        OclCoreError::ApiWrapper(_) => anyhow!(
            "No OpenCL platforms found ({}). {}",
            err,
            OPENCL_INSTALL_HINT
        ),
        other => anyhow!(
            "Failed to query OpenCL platforms ({}). {}",
            other,
            OPENCL_INSTALL_HINT
        ),
    }
}

fn list_platforms_with<F>(get_ids: F) -> anyhow::Result<Vec<ClPlatform>>
where
    F: FnOnce() -> core::Result<Vec<core::PlatformId>>,
{
    let platform_ids = get_ids().map_err(format_platform_query_error)?;
    if platform_ids.is_empty() {
        return Err(anyhow!(
            "No OpenCL platforms found. {}",
            OPENCL_INSTALL_HINT
        ));
    }
    Ok(ClPlatform::list_from_core(platform_ids))
}

fn list_devices_with<P, L, I>(platforms: Vec<P>, mut list_for_platform: L) -> anyhow::Result<Vec<I>>
where
    L: FnMut(P) -> anyhow::Result<Vec<I>>,
{
    let mut res = Vec::new();
    for platform in platforms {
        res.extend(list_for_platform(platform)?);
    }
    if res.is_empty() {
        return Err(anyhow!("No OpenCL devices found. {}", OPENCL_INSTALL_HINT));
    }
    Ok(res)
}

fn select_devices<T>(all_devices: Vec<T>, mut selection: Vec<usize>) -> anyhow::Result<Vec<T>> {
    let devices = if selection.is_empty() {
        all_devices
    } else {
        selection.sort_unstable();
        all_devices
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| selection.binary_search(idx).is_ok())
            .map(|(_, device)| device)
            .collect()
    };

    if devices.is_empty() {
        return Err(anyhow!(
            "No matching OpenCL devices found. Run `pmkam list` to see available devices."
        ));
    }

    Ok(devices)
}

impl Device {
    /// Lists all devices from all platforms it can find.
    pub fn list_all() -> anyhow::Result<Vec<Self>> {
        let platforms = list_platforms_with(core::get_platform_ids)?;
        list_devices_with(platforms, |platform| {
            let devices = ClDevice::list_all(platform).map_err(|e| anyhow!(e))?;
            Ok(devices
                .into_iter()
                .map(|device| Self { platform, device })
                .collect())
        })
    }

    /// Lists all devices, then filters down based on a vector of indexes.
    /// If the selection is empty, returns every device.
    pub fn select(selection: Vec<usize>) -> anyhow::Result<Vec<Self>> {
        let all_devices = Device::list_all()?;
        select_devices(all_devices, selection)
    }

    /// Returns the device name.
    pub fn name(&self) -> anyhow::Result<String> {
        self.device.name().map_err(|e| anyhow!(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_platforms_returns_descriptive_error() {
        let err = list_platforms_with(|| Ok(Vec::new())).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("No OpenCL platforms found"), "{msg}");
        assert!(msg.contains(OPENCL_INSTALL_HINT), "{msg}");
    }

    #[test]
    fn platform_query_error_returns_descriptive_error() {
        let err =
            list_platforms_with(|| Err(OclCoreError::from("mock platform failure"))).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Failed to query OpenCL platforms"), "{msg}");
        assert!(msg.contains("mock platform failure"), "{msg}");
        assert!(msg.contains(OPENCL_INSTALL_HINT), "{msg}");
    }

    #[test]
    fn empty_devices_across_platforms_returns_descriptive_error() {
        let err = list_devices_with(vec!["platform-a", "platform-b"], |_| Ok(Vec::<&str>::new()))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("No OpenCL devices found"), "{msg}");
        assert!(msg.contains(OPENCL_INSTALL_HINT), "{msg}");
    }

    #[test]
    fn list_devices_collects_across_all_platforms() {
        let devices = list_devices_with(vec!["p0", "p1"], |p| {
            Ok(vec![format!("{p}-d0"), format!("{p}-d1")])
        })
        .unwrap();
        assert_eq!(devices, vec!["p0-d0", "p0-d1", "p1-d0", "p1-d1"]);
    }

    #[test]
    fn select_devices_filters_or_errors_when_empty() {
        assert_eq!(
            select_devices(vec!["d0", "d1"], vec![]).unwrap(),
            vec!["d0", "d1"]
        );
        assert_eq!(
            select_devices(vec!["d0", "d1", "d2"], vec![2, 0]).unwrap(),
            vec!["d0", "d2"]
        );

        let err = select_devices(vec!["d0", "d1"], vec![99]).unwrap_err();
        assert!(err.to_string().contains("No matching OpenCL devices found"));
    }

    #[test]
    fn list_all_does_not_panic() {
        match Device::list_all() {
            Ok(devices) => assert!(!devices.is_empty()),
            Err(err) => {
                let msg = err.to_string();
                assert!(msg.contains("OpenCL"), "unexpected error: {msg}");
            }
        }
    }
}

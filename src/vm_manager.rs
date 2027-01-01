#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmManager {
    Enabled,
    Disabled,
    Unavailable,
}

const DISABLED_MARKERS: &[&str] = &[
    "vms are not available",
    "libvirt is not running",
    "vm manager is not enabled",
];

pub fn classify_error(err: &str) -> VmManager {
    let lower = err.to_ascii_lowercase();
    if DISABLED_MARKERS.iter().any(|m| lower.contains(m)) {
        VmManager::Disabled
    } else {
        VmManager::Unavailable
    }
}

pub fn classify<T, E: std::fmt::Display>(result: &Result<T, E>) -> VmManager {
    match result {
        Ok(_) => VmManager::Enabled,
        Err(e) => classify_error(&e.to_string()),
    }
}

pub fn activation_instructions() -> &'static str {
    "To enable: Unraid webgui → Settings → VM Manager → set 'Enable VMs' to Yes, then Apply \
     (libvirt starts on the next array start). This requires CPU virtualization extensions \
     (VT-x/AMD-V) to be available to this host — a host that is ITSELF a virtual machine needs \
     nested virtualization exposed by its hypervisor first, and without it VM Manager cannot be \
     enabled here regardless of the setting."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_real_maple_message_is_disabled_not_unavailable() {
        assert_eq!(
            classify_error("Failed to retrieve VM domains: VMs are not available"),
            VmManager::Disabled
        );
    }

    #[test]
    fn libvirt_not_running_is_disabled() {
        assert_eq!(
            classify_error("Internal error: libvirt is not running"),
            VmManager::Disabled
        );
    }

    #[test]
    fn matching_is_case_insensitive() {
        assert_eq!(
            classify_error("FAILED TO RETRIEVE VM DOMAINS: VMS ARE NOT AVAILABLE"),
            VmManager::Disabled
        );
    }

    #[test]
    fn real_faults_stay_unavailable() {
        for err in [
            "Unauthorized",
            "No user session found",
            "Invalid CSRF token",
            "error sending request for url (http://localhost/graphql): connection refused",
            "service not available",
            "host not available",
            "timed out",
        ] {
            assert_eq!(
                classify_error(err),
                VmManager::Unavailable,
                "{err:?} must not be treated as a deliberate disable"
            );
        }
    }

    #[test]
    fn an_ok_result_is_enabled() {
        let ok: Result<u8, String> = Ok(1);
        assert_eq!(classify(&ok), VmManager::Enabled);
    }

    #[test]
    fn an_err_result_routes_through_the_error_classifier() {
        let disabled: Result<u8, String> =
            Err("Failed to retrieve VM domains: VMs are not available".into());
        assert_eq!(classify(&disabled), VmManager::Disabled);
        let broken: Result<u8, String> = Err("Unauthorized".into());
        assert_eq!(classify(&broken), VmManager::Unavailable);
    }

    #[test]
    fn activation_instructions_name_the_nested_virtualization_constraint() {
        let t = activation_instructions();
        assert!(
            t.contains("VM Manager"),
            "must name where the setting lives"
        );
        assert!(t.contains("nested virtualization"));
        assert!(
            t.to_lowercase().contains("vt-x") || t.contains("AMD-V"),
            "must name the CPU requirement"
        );
    }
}

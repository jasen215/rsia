#![allow(dead_code, unused_imports)]
use rsia_provider::secret::{SecretError, SecretSource, SecretState, SecretStore};

#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[test]
fn map_keyring_errors_without_leaking_messages() {
    use rsia_provider::secret::map_keyring_error;
    let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "secret entry name");
    assert_eq!(
        map_keyring_error(keyring::Error::NoEntry),
        SecretError::NotFound
    );
    assert_eq!(
        map_keyring_error(keyring::Error::BadEncoding("encoded".into())),
        SecretError::Corrupt
    );
    assert_eq!(
        map_keyring_error(keyring::Error::NoStorageAccess(Box::new(denied))),
        SecretError::Denied
    );
    let platform = std::io::Error::other("D-Bus session missing");
    assert_eq!(
        map_keyring_error(keyring::Error::PlatformFailure(Box::new(platform))),
        SecretError::Unavailable
    );
    // The mapping result has no payload, so the original text cannot escape.
    assert_eq!(format!("{:?}", SecretError::Denied), "Denied");
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
#[test]
fn a_backend_that_is_absent_reports_unsupported_not_a_value() {
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    assert_eq!(
        rsia_provider::secret::KeychainStore
            .describe(&source)
            .unwrap(),
        SecretState::Unsupported
    );
    assert!(matches!(
        rsia_provider::secret::KeychainStore.get(&source),
        Err(SecretError::Unavailable)
    ));
}

#[test]
#[ignore = "needs a real login keychain; run with just provider-keychain-smoke"]
fn secret_keychain_real() {
    use rsia_extension::SecretValue;
    use rsia_provider::secret::KeychainStore;
    let provider_id = format!("rsia-p33-{}", std::process::id());
    let source = SecretSource::Keychain {
        provider_id: provider_id.clone(),
    };
    KeychainStore
        .put(&source, SecretValue::new("round-trip"))
        .unwrap();
    assert_eq!(
        KeychainStore.describe(&source).unwrap(),
        SecretState::Present
    );
    assert_eq!(KeychainStore.get(&source).unwrap().expose(), "round-trip");
    assert!(KeychainStore.delete(&source).unwrap());
    assert_eq!(
        KeychainStore.describe(&source).unwrap(),
        SecretState::Absent
    );
}

#![allow(dead_code, unused_imports)]
use rsia_protocol::{MINIMAL_PRESET_ID, PresetId, STANDARD_PRESET_ID};

#[test]
fn builtin_preset_names_and_ids_round_trip() {
    assert_eq!(
        PresetId::from_builtin_name("standard"),
        Some(PresetId::standard())
    );
    assert_eq!(
        PresetId::from_builtin_name("minimal"),
        Some(PresetId::minimal())
    );
    assert_eq!(PresetId::from_builtin_name("Standard"), None);
    assert_eq!(
        PresetId::from_builtin_name("01JCE7Y8Z6QK4M2N8V3T5B9X20"),
        None
    );
    assert_eq!(PresetId::standard().to_string(), STANDARD_PRESET_ID);
    assert_eq!(PresetId::minimal().to_string(), MINIMAL_PRESET_ID);
}

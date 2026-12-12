//! Approval binding for host Git/SSH operations (spec 259 §6.4).

use serde_json::Value;

/// The fields one host approval is bound to.
///
/// Any change to a field changes the digest, so an approval cannot be reused
/// for a different session, tool, argument set, profile, or expiry.
#[derive(Debug, Clone, PartialEq)]
pub struct HostApprovalBinding {
    /// The approval's session.
    pub session_id: String,
    /// The wire tool id.
    pub tool_id: String,
    /// The canonical request arguments.
    pub canonical_args: Value,
    /// The resolved host profile hash.
    pub profile_hash: String,
    /// The approval expiry in Unix milliseconds.
    pub expires_at: u64,
}

impl HostApprovalBinding {
    /// The canonical JSON text of the bound arguments.
    #[must_use]
    pub fn canonical_args_text(&self) -> String {
        canonicalize_args(&self.canonical_args)
    }

    /// The stable digest of every bound field.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut buffer = Vec::new();
        push_str(&mut buffer, &self.session_id);
        push_str(&mut buffer, &self.tool_id);
        push_str(&mut buffer, &self.canonical_args_text());
        push_str(&mut buffer, &self.profile_hash);
        buffer.extend_from_slice(&self.expires_at.to_le_bytes());
        format!(
            "sha256:{}",
            crate::surface::sha256_hex_parts(&[buffer.as_slice()])
        )
    }
}

/// Canonical JSON for an approval argument object.
#[must_use]
pub fn canonicalize_args(value: &Value) -> String {
    crate::context::canonical_json(value)
}

fn push_str(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{HostApprovalBinding, canonicalize_args};

    fn binding() -> HostApprovalBinding {
        HostApprovalBinding {
            session_id: "sess".into(),
            tool_id: "ssh_exec".into(),
            canonical_args: json!({"host": "build", "argv": ["uname", "-a"], "cwd": null}),
            profile_hash: "sha256:abc".into(),
            expires_at: 1_000,
        }
    }

    #[test]
    fn the_same_binding_has_the_same_digest() {
        let binding = binding();
        assert_eq!(binding.digest(), binding.digest());
    }

    #[test]
    fn changing_any_bound_field_changes_the_digest() {
        let base = binding();
        let original = base.digest();

        let mut changed = base.clone();
        changed.session_id = "other".into();
        assert_ne!(changed.digest(), original);

        let mut changed = base.clone();
        changed.tool_id = "git_fetch".into();
        assert_ne!(changed.digest(), original);

        let mut changed = base.clone();
        changed.canonical_args = json!({"host": "other"});
        assert_ne!(changed.digest(), original);

        let mut changed = base.clone();
        changed.profile_hash = "sha256:def".into();
        assert_ne!(changed.digest(), original);

        let mut changed = base.clone();
        changed.expires_at += 1;
        assert_ne!(changed.digest(), original);
    }

    #[test]
    fn object_key_order_does_not_change_the_digest() {
        let a = HostApprovalBinding {
            canonical_args: json!({"a": 1, "b": 2}),
            ..binding()
        };
        let b = HostApprovalBinding {
            canonical_args: json!({"b": 2, "a": 1}),
            ..binding()
        };
        assert_eq!(a.digest(), b.digest());
        assert_eq!(
            canonicalize_args(&a.canonical_args),
            canonicalize_args(&b.canonical_args)
        );
    }

    #[test]
    fn canonical_args_text_is_stable() {
        let binding = binding();
        assert_eq!(binding.canonical_args_text(), binding.canonical_args_text());
        assert!(!binding.canonical_args_text().contains("  "));
    }
}

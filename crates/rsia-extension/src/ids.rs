//! Seam-facing identifier newtypes.
//!
//! Each identifier wraps a non-empty `String` and serializes as a bare JSON
//! string. Construction goes through `new`, which rejects the empty string, so
//! a deserialized identifier is always non-empty as well. `From<&str>` is
//! deliberately absent: an infallible conversion cannot enforce that rule.

use std::fmt;
use std::hash::Hash;

use serde::{Deserialize, Deserializer, Serialize};

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wraps a non-empty identifier.
            ///
            /// # Errors
            ///
            /// Returns an error message when `value` is empty.
            pub fn new(value: impl Into<String>) -> Result<Self, String> {
                let value = value.into();
                if value.is_empty() {
                    return Err(concat!(stringify!($name), " must not be empty").to_owned());
                }
                Ok(Self(value))
            }

            /// Borrows the identifier as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        // `#[serde(transparent)]` and `#[serde(try_from = "String")]` cannot be
        // combined, so the validating conversion is written by hand. The wire
        // shape is still the bare string produced by the transparent `Serialize`.
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::try_from(value).map_err(serde::de::Error::custom)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type! {
    /// Identifies a registered `Provider`.
    ProviderId
}

id_type! {
    /// Identifies a registered `ContextContributor`.
    ContributorId
}

id_type! {
    /// Identifies a tool in the kernel tool registry.
    ToolId
}

id_type! {
    /// Identifies an extension module hosted by the kernel.
    ModuleId
}

macro_rules! lexicographic_order {
    ($($name:ident),+ $(,)?) => {
        $(
            impl PartialOrd for $name {
                fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                    Some(self.cmp(other))
                }
            }

            impl Ord for $name {
                fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                    self.as_str().cmp(other.as_str())
                }
            }
        )+
    };
}

// Feature 44 orders tools by `ToolId` lexicographically; contributors keep a
// stable order for the same reason. `ProviderId` and `ModuleId` are only used
// for identity and conflict checks, so they stay unordered.
lexicographic_order!(ContributorId, ToolId);

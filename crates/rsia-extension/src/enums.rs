//! Shared seam enums such as `BudgetClass` and `RegistrationKind`.
//!
//! These are closed sets: a wire value outside the set is a deserialization
//! error, never a fallback. Each type exposes `ALL` so callers can enumerate
//! the set and keep their own tables exhaustive.

use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! closed_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: [Self; closed_enum!(@count $($variant)+)] = [$(Self::$variant),+];

            /// The `snake_case` wire name of this variant.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
    (@count $($variant:ident)+) => {
        <[()]>::len(&[$(closed_enum!(@unit $variant)),+])
    };
    (@unit $variant:ident) => {
        ()
    };
}

closed_enum! {
    /// How the context budget may treat a contributor's output.
    BudgetClass {
        Fixed => "fixed",
        Compressible => "compressible",
        Elastic => "elastic",
    }
}

closed_enum! {
    /// The kind of implementation behind a `Registration`.
    RegistrationKind {
        Provider => "provider",
        ToolProvider => "tool_provider",
        Contributor => "contributor",
        Sandbox => "sandbox",
    }
}

impl RegistrationKind {
    /// Position in declaration order, used only to order registration keys.
    const fn rank(self) -> u8 {
        match self {
            Self::Provider => 0,
            Self::ToolProvider => 1,
            Self::Contributor => 2,
            Self::Sandbox => 3,
        }
    }
}

// `RegistrationKind` keys a `BTreeMap` in the registration table, so it needs a
// total order. It is defined here rather than in `closed_enum!` so ordering
// stays a promise of this one type and does not silently apply to `BudgetClass`
// or `Capability`.
impl PartialOrd for RegistrationKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RegistrationKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

closed_enum! {
    /// A capability an extension may request in its manifest.
    Capability {
        FsRead => "fs_read",
        FsWrite => "fs_write",
        NetEgress => "net_egress",
        ToolInvoke => "tool_invoke",
        McpConnect => "mcp_connect",
        CodeExecute => "code_execute",
        ConfigWrite => "config_write",
        MemoryWrite => "memory_write",
        AgentPeer => "agent_peer",
    }
}

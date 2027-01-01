//! Generic argv helpers shared by the command rules and the git grammar; the
//! `has_*` predicates are also reused by `permissions::suggest` (spec 302.8
//! §2.1), and `has_dynamic_shell_syntax` reads one shell word for expansion
//! (spec 340 C2).

pub(super) fn values(args: &[String]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            values.extend(args[index + 1..].iter().cloned());
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            index += 1;
            continue;
        }
        values.push(arg.clone());
        index += 1;
    }
    values
}

pub(super) fn values_after(args: &[String], flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if flags.contains(&arg.as_str()) {
            if let Some(value) = args.get(index + 1) {
                values.push(value.clone());
            }
            continue;
        }
        for flag in flags {
            if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
                values.push(value.to_owned());
                break;
            }
            if flag.len() == 2 && arg.starts_with(flag) && arg.len() > flag.len() {
                values.push(arg[flag.len()..].to_owned());
                break;
            }
        }
    }
    values
}

pub(super) fn value_after_flag(args: &[String], flags: &[&str]) -> Option<String> {
    args.iter().enumerate().find_map(|(index, arg)| {
        flags
            .contains(&arg.as_str())
            .then(|| args.get(index + 1).cloned())
            .flatten()
    })
}

pub(super) fn attached_value(args: &[String], flags: &[&str]) -> Option<String> {
    for arg in args {
        for flag in flags {
            if arg == flag {
                continue;
            }
            if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
                return Some(value.to_owned());
            }
            if flag.len() == 2 && arg.starts_with(flag) && arg.len() > flag.len() {
                return Some(arg[flag.len()..].to_owned());
            }
        }
    }
    None
}

pub(crate) fn has_flag(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|arg| flags.contains(&arg.as_str()))
}

pub(crate) fn has_prefix(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|arg| {
        flags.iter().any(|flag| {
            arg == flag
                || arg.strip_prefix(flag).is_some_and(|rest| {
                    // `-i.bak` is in-place; `--in-place=.bak` is in-place.
                    rest.starts_with('.') || rest.starts_with('=')
                })
        })
    })
}

pub(crate) fn has_short(args: &[String], flag: char) -> bool {
    args.iter().any(|arg| {
        arg.starts_with('-') && !arg.starts_with("--") && arg.chars().skip(1).any(|c| c == flag)
    })
}

/// Whether a shell payload carries dynamic expansion or unquoted glob
/// metacharacters (spec 340 C2): `$`, a backtick, or an unquoted
/// `* ? [ { \`. The shell expands these before a program sees its arguments.
#[must_use]
pub(super) fn has_dynamic_shell_syntax(payload: &str) -> bool {
    let mut in_single_quotes = false;
    let mut in_double_quotes = false;
    for &byte in payload.as_bytes() {
        match byte {
            b'\'' if !in_double_quotes => in_single_quotes = !in_single_quotes,
            b'"' if !in_single_quotes => in_double_quotes = !in_double_quotes,
            b'$' | b'`' => return true,
            b'*' | b'?' | b'[' | b'{' | b'\\' if !in_single_quotes => return true,
            _ => {}
        }
    }
    false
}

#![forbid(unsafe_code)]

//! Cached `ssh -Q oxssh-rich` capability discovery and `ssh` -> `oxssh` fallback resolution.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use crate::protocol::{ParsedCapability, RICH_ENV_DISABLE, parse_capability_line};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    canonical_path: PathBuf,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSshProgram {
    pub program_path: PathBuf,
    pub capability: ParsedCapability,
}

fn cache() -> &'static Mutex<HashMap<CacheKey, ParsedCapability>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, ParsedCapability>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_env_disabled() -> bool {
    let Ok(val) = env::var(RICH_ENV_DISABLE) else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

pub fn resolve_binary_on_path(name: &str) -> Option<PathBuf> {
    let direct = Path::new(name);
    if name.contains('/') {
        if is_executable_file(direct) {
            return Some(fs::canonicalize(direct).unwrap_or_else(|_| direct.to_path_buf()));
        }
        return None;
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            dir.join(name)
        };
        if is_executable_file(&candidate) {
            return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

pub fn probe_binary(path: &Path) -> ParsedCapability {
    let Ok(meta) = fs::metadata(path) else {
        return ParsedCapability::default();
    };
    let canonical_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = CacheKey {
        canonical_path: canonical_path.clone(),
        modified: meta.modified().ok(),
    };

    if let Ok(guard) = cache().lock()
        && let Some(hit) = guard.get(&key)
    {
        return hit.clone();
    }

    let cap = match Command::new(&canonical_path)
        .args(["-Q", "oxssh-rich"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_capability_line(&text)
        }
        _ => ParsedCapability::default(),
    };

    if let Ok(mut guard) = cache().lock() {
        guard.insert(key, cap.clone());
    }
    cap
}

/// Resolve the SSH binary to launch for `oxssh://`.
///
/// - When `explicit_program` is non-empty, probes that binary directly.
/// - Otherwise probes `ssh` on `PATH`; if `ssh` does not advertise `oxssh-rich`,
///   probes `oxssh` on `PATH` and selects it if supported; otherwise falls back
///   to `ssh` so plain `ssh-ng://` compatibility is preserved.
pub fn resolve_ssh_program(explicit_program: Option<&str>) -> ResolvedSshProgram {
    if let Some(explicit) = explicit_program.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(resolved) = resolve_binary_on_path(explicit) {
            let capability = probe_binary(&resolved);
            return ResolvedSshProgram {
                program_path: resolved,
                capability,
            };
        }
        return ResolvedSshProgram {
            program_path: PathBuf::from(explicit),
            capability: ParsedCapability::default(),
        };
    }

    let ssh_resolved = resolve_binary_on_path("ssh");
    if let Some(ref ssh_path) = ssh_resolved {
        let cap = probe_binary(ssh_path);
        if cap.supported {
            return ResolvedSshProgram {
                program_path: ssh_path.clone(),
                capability: cap,
            };
        }
    }

    if let Some(oxssh_path) = resolve_binary_on_path("oxssh") {
        let cap = probe_binary(&oxssh_path);
        if cap.supported {
            return ResolvedSshProgram {
                program_path: oxssh_path,
                capability: cap,
            };
        }
    }

    ResolvedSshProgram {
        program_path: ssh_resolved.unwrap_or_else(|| PathBuf::from("ssh")),
        capability: ParsedCapability::default(),
    }
}

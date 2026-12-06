//! Security controls, canonical `--allow-dir` path sandbox, `--read-only` enforcement,
//! safe regex compilation, resource bounds, and atomic file write helper.

use crate::hash_util::random_hex;
use crate::protocol::{ReadOnlyPolicy, ToolError};
use regex::{Regex, RegexBuilder};
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

// Server defaults and strict input/resource caps.
pub const DEFAULT_MAX_SESSIONS: usize = 16;
pub const MIN_MAX_SESSIONS: usize = 1;
pub const MAX_MAX_SESSIONS: usize = 128;

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024; // 256 KiB
pub const MIN_MAX_RESPONSE_BYTES: usize = 16 * 1024; // 16 KiB
pub const MAX_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

pub const MAX_INLINE_BINARY_BYTES: usize = 48 * 1024 * 1024; // 48 MiB
pub const MAX_DISK_BINARY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const MAX_WIRE_MESSAGE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

pub const MAX_READ_BYTES: usize = 65_536;
pub const MAX_DISASM_BYTES: usize = 65_536;
pub const MAX_DISASM_INSNS: usize = 4_096;
pub const MAX_RAW_DISASM_BYTES: usize = 16_384;
pub const MAX_C_STRING_BYTES: usize = 16_384;
pub const MAX_STRUCT_COUNT: usize = 64;
pub const MAX_STRUCT_DEPTH: usize = 8;
pub const MAX_POINTER_DEPTH: usize = 8;
pub const MAX_CALL_GRAPH_DEPTH: usize = 6;
pub const MAX_CALL_GRAPH_NODES: usize = 500;
pub const MAX_CALL_PATH_DEPTH: usize = 20;
pub const MAX_CALL_PATH_COUNT: usize = 20;
pub const MAX_DECOMPILE_BATCH: usize = 32;
pub const MAX_REGEX_LEN: usize = 4_096;
pub const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
pub const REGEX_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
pub const MIN_SIG_BYTES: usize = 8;
pub const MAX_SIG_BYTES: usize = 128;
pub const MAX_NOP_SLED_BYTES: usize = 4_096;
pub const MAX_HEADER_IMPORT_BYTES: usize = 2 * 1024 * 1024;

/// Active sandbox and policy configuration shared by all tool handlers.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub read_only: bool,
    pub allowed_dirs: Vec<PathBuf>,
    pub max_response_bytes: usize,
    pub max_disk_binary_bytes: u64,
    pub max_inline_binary_bytes: usize,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            read_only: false,
            allowed_dirs: Vec::new(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_disk_binary_bytes: MAX_DISK_BINARY_BYTES,
            max_inline_binary_bytes: MAX_INLINE_BINARY_BYTES,
        }
    }
}

impl SecurityConfig {
    /// Constructs a validated `SecurityConfig`, canonicalizing every `--allow-dir` root.
    pub fn new(
        read_only: bool,
        allowed_dirs_raw: &[PathBuf],
        max_response_bytes: usize,
    ) -> Result<Self, String> {
        let mut allowed_dirs: Vec<PathBuf> = Vec::with_capacity(allowed_dirs_raw.len());
        for dir in allowed_dirs_raw {
            let s = dir.to_string_lossy();
            if s.contains('\0') {
                return Err("allowed directory path contains NUL byte".to_string());
            }
            let canon = fs::canonicalize(dir).map_err(|e| {
                format!(
                    "failed to canonicalize --allow-dir '{}': {e}",
                    dir.display()
                )
            })?;
            if !canon.is_dir() {
                return Err(format!(
                    "--allow-dir '{}' is not a directory",
                    dir.display()
                ));
            }
            let norm = normalize_canonical_path(&canon);
            if !allowed_dirs.iter().any(|existing| paths_equal(existing, &norm)) {
                allowed_dirs.push(norm);
            }
        }

        Ok(Self {
            read_only,
            allowed_dirs,
            max_response_bytes: max_response_bytes
                .clamp(MIN_MAX_RESPONSE_BYTES, MAX_MAX_RESPONSE_BYTES),
            max_disk_binary_bytes: MAX_DISK_BINARY_BYTES,
            max_inline_binary_bytes: MAX_INLINE_BINARY_BYTES,
        })
    }

    /// Central `--read-only` check run before tool dispatch (and inside `ConditionalMutating` tools).
    pub fn check_read_only(
        &self,
        tool_name: &str,
        policy: ReadOnlyPolicy,
        is_mutating_call: bool,
    ) -> Result<(), ToolError> {
        if !self.read_only {
            return Ok(());
        }
        match policy {
            ReadOnlyPolicy::ReadOnly | ReadOnlyPolicy::SessionLifecycle => Ok(()),
            ReadOnlyPolicy::Mutating => Err(ToolError::read_only(tool_name)),
            ReadOnlyPolicy::ConditionalMutating => {
                if is_mutating_call {
                    Err(ToolError::read_only(tool_name))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Validates an existing input file path against `--allow-dir` (resolving symlinks, junctions, and `..`).
    pub fn check_input_path(&self, raw: &str) -> Result<PathBuf, ToolError> {
        validate_raw_path_chars(raw)?;
        let candidate = absolutize_path(Path::new(raw))?;
        let canon = match fs::canonicalize(&candidate) {
            Ok(c) => c,
            Err(e) => {
                // Close filesystem existence/permission oracle outside `--allow-dir`:
                // verify ancestor confinement before surfacing `NOT_FOUND` or `IO_ERROR`.
                if !self.allowed_dirs.is_empty() {
                    self.check_output_path(raw)?;
                }
                return Err(if e.kind() == std::io::ErrorKind::NotFound {
                    ToolError::not_found(format!("file not found: '{raw}'"))
                } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                    ToolError::path_denied(format!("permission denied accessing '{raw}': {e}"))
                } else {
                    ToolError::io(format!("failed to resolve path '{raw}': {e}"))
                });
            }
        };
        let norm = normalize_canonical_path(&canon);
        self.assert_within_allowed_dirs(&norm, raw)?;
        Ok(norm)
    }

    /// Validates a file path for creation or overwrite against `--allow-dir`.
    ///
    /// Rejects NUL bytes, Windows device paths, `..` components inside non-existent path tails,
    /// dangling symlinks, and existing symlinks whose resolved targets escape allowed roots.
    pub fn check_output_path(&self, raw: &str) -> Result<PathBuf, ToolError> {
        validate_raw_path_chars(raw)?;
        let candidate = absolutize_path(Path::new(raw))?;

        if self.allowed_dirs.is_empty() {
            return Ok(candidate);
        }

        // If target already exists (even as a symlink), check symlink metadata + canonicalize.
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                let target = fs::canonicalize(&candidate).map_err(|_| {
                    ToolError::path_denied(format!(
                        "output path '{raw}' is a dangling or unresolvable symlink"
                    ))
                })?;
                let norm = normalize_canonical_path(&target);
                self.assert_within_allowed_dirs(&norm, raw)?;
                return Ok(norm);
            }
            let canon = fs::canonicalize(&candidate).map_err(|e| {
                ToolError::path_denied(format!("cannot canonicalize output path '{raw}': {e}"))
            })?;
            let norm = normalize_canonical_path(&canon);
            self.assert_within_allowed_dirs(&norm, raw)?;
            return Ok(norm);
        }

        // Walk upward to the deepest existing ancestor, collecting tail components.
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = candidate.as_path();
        loop {
            match fs::symlink_metadata(cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let resolved = fs::canonicalize(cursor).map_err(|_| {
                            ToolError::path_denied(format!(
                                "ancestor of '{raw}' is a dangling symlink"
                            ))
                        })?;
                        let norm_anc = normalize_canonical_path(&resolved);
                        self.assert_within_allowed_dirs(&norm_anc, raw)?;
                        let mut full = norm_anc;
                        for part in tail.into_iter().rev() {
                            full.push(part);
                        }
                        self.assert_within_allowed_dirs(&full, raw)?;
                        return Ok(full);
                    }
                    let canon_anc = fs::canonicalize(cursor).map_err(|e| {
                        ToolError::path_denied(format!(
                            "cannot canonicalize ancestor of '{raw}': {e}"
                        ))
                    })?;
                    let norm_anc = normalize_canonical_path(&canon_anc);
                    self.assert_within_allowed_dirs(&norm_anc, raw)?;
                    let mut full = norm_anc;
                    for part in tail.into_iter().rev() {
                        full.push(part);
                    }
                    self.assert_within_allowed_dirs(&full, raw)?;
                    return Ok(full);
                }
                Err(_) => {
                    let Some(parent) = cursor.parent() else {
                        return Err(ToolError::path_denied(format!(
                            "output path '{raw}' has no existing root directory"
                        )));
                    };
                    // Extract the last component directly so `..` isn't silently eaten by file_name().
                    match cursor.components().next_back() {
                        Some(Component::Normal(name)) => {
                            #[cfg(windows)]
                            if name.to_string_lossy().contains(':') {
                                return Err(ToolError::path_denied(format!(
                                    "output path '{raw}' contains disallowed colon in filename"
                                )));
                            }
                            tail.push(name.to_os_string());
                        }
                        Some(Component::ParentDir) => {
                            return Err(ToolError::path_denied(format!(
                                "output path '{raw}' contains '..' traversal in non-existent tail"
                            )));
                        }
                        Some(Component::CurDir) => {}
                        _ => {
                            return Err(ToolError::path_denied(format!(
                                "output path '{raw}' contains invalid path component"
                            )));
                        }
                    }
                    if parent == cursor {
                        return Err(ToolError::path_denied(format!(
                            "output path '{raw}' escapes allowed directories"
                        )));
                    }
                    cursor = parent;
                }
            }
        }
    }

    /// Checks a binary file's byte length against `max_disk_binary_bytes`.
    pub fn validate_binary_file_size(&self, path: &Path) -> Result<u64, ToolError> {
        let meta = fs::metadata(path).map_err(|e| {
            ToolError::io(format!("failed to stat '{}': {e}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(ToolError::invalid_input(format!(
                "'{}' is not a regular file",
                path.display()
            )));
        }
        let size = meta.len();
        if size == 0 {
            return Err(ToolError::invalid_input(format!(
                "'{}' is empty (0 bytes)",
                path.display()
            )));
        }
        if size > self.max_disk_binary_bytes {
            return Err(ToolError::out_of_range(format!(
                "binary '{}' size ({size} bytes) exceeds limit ({} bytes)",
                path.display(),
                self.max_disk_binary_bytes
            )));
        }
        Ok(size)
    }

    fn assert_within_allowed_dirs(&self, normalized: &Path, raw: &str) -> Result<(), ToolError> {
        if self.allowed_dirs.is_empty() {
            return Ok(());
        }
        if self
            .allowed_dirs
            .iter()
            .any(|root| path_starts_with(normalized, root))
        {
            Ok(())
        } else {
            Err(ToolError::path_denied(format!(
                "path '{raw}' is outside the configured --allow-dir root(s)"
            ))
            .with_hint("Pass an additional --allow-dir <dir> flag to grant access."))
        }
    }

    /// Returns normalized allowed directory strings for diagnostics (`server_info`).
    pub fn allowed_dir_strings(&self) -> Vec<String> {
        self.allowed_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }
}

fn validate_raw_path_chars(raw: &str) -> Result<(), ToolError> {
    if raw.trim().is_empty() {
        return Err(ToolError::invalid_params("path must not be empty"));
    }
    if raw.contains('\0') {
        return Err(ToolError::path_denied("path contains NUL byte"));
    }
    #[cfg(windows)]
    {
        // Block Win32 device & NT object namespace paths (`\\.\`, `\\?\GLOBALROOT`, `\??\`, etc.).
        let normalized_lower = raw.replace('/', "\\").to_ascii_lowercase();
        if normalized_lower.starts_with(r"\\.\")
            || normalized_lower == r"\\."
            || normalized_lower.starts_with(r"\\?\globalroot")
            || normalized_lower.starts_with(r"\\?\global\")
            || normalized_lower.starts_with(r"\\?\device\")
            || normalized_lower.starts_with(r"\\?\pipe\")
            || normalized_lower.starts_with(r"\??\")
        {
            return Err(ToolError::path_denied(format!(
                "Win32 device or NT object namespace path denied: '{raw}'"
            )));
        }
    }
    Ok(())
}

fn absolutize_path(p: &Path) -> Result<PathBuf, ToolError> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| ToolError::io(format!("failed to determine current directory: {e}")))?;
        Ok(cwd.join(p))
    }
}

/// Strips Windows verbatim `\\?\` / `\\?\UNC\` prefixes for consistent comparison.
pub fn normalize_canonical_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    path_starts_with(a, b) && path_starts_with(b, a)
}

fn path_starts_with(path: &Path, root: &Path) -> bool {
    let mut p_it = path.components();
    for r_comp in root.components() {
        let Some(p_comp) = p_it.next() else {
            return false;
        };
        if !component_eq(&p_comp, &r_comp) {
            return false;
        }
    }
    true
}

fn component_eq(a: &Component<'_>, b: &Component<'_>) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a.as_os_str() == b.as_os_str()
    }
}

/// Compiles a regex with strict pattern-length, NFA, and DFA size limits to prevent ReDoS/OOM.
pub fn compile_safe_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, ToolError> {
    if pattern.is_empty() {
        return Err(ToolError::invalid_pattern("regex pattern must not be empty"));
    }
    if pattern.len() > MAX_REGEX_LEN {
        return Err(ToolError::invalid_pattern(format!(
            "regex pattern exceeds maximum length of {MAX_REGEX_LEN} bytes"
        )));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|e| ToolError::invalid_pattern(format!("invalid regex '{pattern}': {e}")))
}

/// Validates an explicit caller-supplied session identifier slug (`[a-zA-Z0-9_-]{1,48}`, not `"active"`).
pub fn validate_session_slug(slug: &str) -> Result<(), ToolError> {
    if slug.is_empty() || slug.len() > 48 {
        return Err(ToolError::invalid_input(
            "session_id must be 1..=48 characters long",
        ));
    }
    if slug.eq_ignore_ascii_case("active") {
        return Err(ToolError::invalid_input(
            "session_id 'active' is reserved to reference the active session",
        ));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ToolError::invalid_input(
            "session_id may only contain ASCII letters, digits, '_' and '-'",
        ));
    }
    Ok(())
}

/// Writes `bytes` atomically via a sibling temporary file + rename (Windows replace-safe).
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            ToolError::io(format!(
                "failed to create parent directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let suffix = random_hex(6).unwrap_or_else(|_| format!("{}", std::process::id()));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.{suffix}.tmp"));

    {
        let mut f = fs::File::create(&tmp_path).map_err(|e| {
            ToolError::io(format!(
                "failed to create temp file '{}': {e}",
                tmp_path.display()
            ))
        })?;
        f.write_all(bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ToolError::io(format!("failed to write '{}': {e}", tmp_path.display()))
        })?;
        f.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ToolError::io(format!("failed to sync '{}': {e}", tmp_path.display()))
        })?;
    }

    if let Err(first_err) = fs::rename(&tmp_path, path) {
        #[cfg(windows)]
        {
            if path.exists() {
                let bak = path.with_file_name(format!(".{file_name}.{suffix}.swapbak"));
                if fs::rename(path, &bak).is_ok() {
                    match fs::rename(&tmp_path, path) {
                        Ok(()) => {
                            let _ = fs::remove_file(&bak);
                            return Ok(());
                        }
                        Err(e2) => {
                            let _ = fs::rename(&bak, path);
                            let _ = fs::remove_file(&tmp_path);
                            return Err(ToolError::io(format!(
                                "failed to replace '{}': {e2}",
                                path.display()
                            )));
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(ToolError::io(format!(
            "failed to commit '{}': {first_err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;

    #[test]
    fn read_only_policy_matrix() {
        let ro = SecurityConfig {
            read_only: true,
            ..Default::default()
        };
        assert!(ro.check_read_only("t", ReadOnlyPolicy::ReadOnly, false).is_ok());
        assert!(
            ro.check_read_only("t", ReadOnlyPolicy::SessionLifecycle, false)
                .is_ok()
        );
        assert_eq!(
            ro.check_read_only("t", ReadOnlyPolicy::Mutating, true)
                .unwrap_err()
                .code,
            ErrorCode::ReadOnlyMode
        );
        assert!(
            ro.check_read_only("t", ReadOnlyPolicy::ConditionalMutating, false)
                .is_ok()
        );
        assert_eq!(
            ro.check_read_only("t", ReadOnlyPolicy::ConditionalMutating, true)
                .unwrap_err()
                .code,
            ErrorCode::ReadOnlyMode
        );
    }

    #[test]
    fn allow_dir_sandbox_blocks_traversal_and_nul() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("sandbox");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let ok_file = allowed.join("sample.bin");
        let bad_file = outside.join("secret.bin");
        fs::write(&ok_file, b"ok").unwrap();
        fs::write(&bad_file, b"nope").unwrap();

        let cfg = SecurityConfig::new(false, &[allowed.clone()], DEFAULT_MAX_RESPONSE_BYTES).unwrap();
        assert!(cfg.check_input_path(ok_file.to_str().unwrap()).is_ok());
        assert_eq!(
            cfg.check_input_path(bad_file.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::PathDenied
        );
        let escape = allowed.join("..").join("outside").join("secret.bin");
        assert_eq!(
            cfg.check_input_path(escape.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::PathDenied
        );
        let nonexist_escape = allowed.join("new_sub").join("..").join("..").join("outside").join("out.bin");
        assert_eq!(
            cfg.check_output_path(nonexist_escape.to_str().unwrap())
                .unwrap_err()
                .code,
            ErrorCode::PathDenied
        );
        let valid_out = allowed.join("nested").join("export.c");
        assert!(cfg.check_output_path(valid_out.to_str().unwrap()).is_ok());
        assert_eq!(
            cfg.check_input_path("foo\0bar").unwrap_err().code,
            ErrorCode::PathDenied
        );
    }

    #[test]
    fn regex_size_limit_and_session_slug() {
        assert!(compile_safe_regex("foo.*bar", true).is_ok());
        assert!(compile_safe_regex("a{1000000}", false).is_err());
        assert!(compile_safe_regex(&"a".repeat(MAX_REGEX_LEN + 1), false).is_err());
        assert!(validate_session_slug("my_bin-1").is_ok());
        assert!(validate_session_slug("active").is_err());
        assert!(validate_session_slug("bad/id").is_err());
    }
}

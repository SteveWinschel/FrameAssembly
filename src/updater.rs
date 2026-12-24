//! Self-update command (`frameassembly update`) for the FrameAssembly CLI binary.
//!
//! This module resolves the latest stable release via GitHub `/releases/latest` redirects with a
//! Crates.io sparse-index fallback, prefers `cargo install --locked --force` when `cargo` and
//! `rustc >= 1.89.0` are already active, falls back directly to a SHA-256-verified prebuilt
//! GitHub Release binary when Rust/Cargo is absent or `cargo install` fails, atomically swaps the
//! executable across Linux, macOS, and Windows, and refreshes existing shell completions.

use miette::{IntoDiagnostic, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, Write as _};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current compiled crate version.
const CURRENT_VERSION_STR: &str = env!("CARGO_PKG_VERSION");
/// Platform-native executable filename for FrameAssembly.
const BIN_NAME: &str = if cfg!(windows) {
    "frameassembly.exe"
} else {
    "frameassembly"
};
/// Minimum Rust compiler version (`1.89.0`).
const MIN_RUST_VERSION: SemVer = SemVer {
    major: 1,
    minor: 89,
    patch: 0,
};
/// GitHub latest-release redirect endpoint (avoids REST API rate limits).
const RELEASES_LATEST_URL: &str = "https://github.com/SteveWinschel/FrameAssembly/releases/latest";
/// Base URL for pinned GitHub Release downloads.
const RELEASES_DOWNLOAD_BASE: &str =
    "https://github.com/SteveWinschel/FrameAssembly/releases/download";
/// Crates.io sparse index URL for `frameassembly`.
const CRATES_SPARSE_INDEX_URL: &str = "https://index.crates.io/fr/am/frameassembly";
/// Monotonic counter isolating temporary working directories.
static TEMP_WORK_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Strict `(major, minor, patch)` semantic version tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    /// Major version component.
    major: u64,
    /// Minor version component.
    minor: u64,
    /// Patch version component.
    patch: u64,
}

impl SemVer {
    /// Parses strict `X.Y.Z` syntax (rejecting pre-release/build suffixes).
    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('.');
        let (major_str, minor_str, patch_str) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let parse_component = |segment: &str| {
            (!segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| segment.parse().ok())?
        };
        Some(Self {
            major: parse_component(major_str)?,
            minor: parse_component(minor_str)?,
            patch: parse_component(patch_str)?,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// RAII temporary working directory deleted automatically on drop.
struct TempWorkDir(
    /// Temporary working directory path removed on drop.
    PathBuf,
);

impl TempWorkDir {
    /// Creates an exclusive `0o700` (on Unix) isolated directory under `std::env::temp_dir()`.
    fn new(prefix: &str) -> Result<Self> {
        let base_dir = std::env::temp_dir();
        let process_id = std::process::id();
        for _ in 0..16 {
            let sequence_id = TEMP_WORK_COUNTER.fetch_add(1, Ordering::Relaxed);
            let timestamp_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0u128, |duration| duration.as_nanos());
            let directory = base_dir.join(format!(
                "frameassembly_{prefix}_{process_id}_{sequence_id}_{timestamp_nanos:x}"
            ));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut unix_builder = DirBuilder::new();
                unix_builder.mode(0o700);
                unix_builder
            };
            #[cfg(not(unix))]
            let builder = DirBuilder::new();
            match builder.create(&directory) {
                Ok(()) => return Ok(Self(directory)),
                Err(io_error) if io_error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(io_error) => return Err(io_error).into_diagnostic(),
            }
        }
        Err(miette::miette!(
            "Failed to allocate a unique temporary directory"
        ))
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Discovered Rust toolchain availability on the local system.
struct ToolchainProbe {
    /// Resolved `<CARGO_HOME>/bin` directory.
    cargo_bin: Option<PathBuf>,
    /// Child `PATH` with `<CARGO_HOME>/bin` prepended.
    child_path: OsString,
    /// Discovered `cargo` executable.
    cargo_exe: Option<PathBuf>,
    /// Parsed `rustc` version.
    rustc_version: Option<SemVer>,
}

impl ToolchainProbe {
    /// Returns `true` when `cargo` and `rustc >= 1.89.0` are available.
    fn is_ready(&self) -> bool {
        self.cargo_exe.is_some()
            && self
                .rustc_version
                .is_some_and(|version| version >= MIN_RUST_VERSION)
    }
}

/// Removes leftover `<exe_dir>/frameassembly.exe.old` from a prior Windows update.
#[cfg(windows)]
pub(crate) fn cleanup_stale_windows_old_exe() {
    if let Ok(executable_path) = std::env::current_exe()
        && let Some(parent_dir) = executable_path.parent()
    {
        let _ = fs::remove_file(parent_dir.join("frameassembly.exe.old"));
    }
}

/// No-op on non-Windows targets.
#[cfg(not(windows))]
pub(crate) fn cleanup_stale_windows_old_exe() {}

/// Runs `frameassembly update` to check for and install newer stable releases.
pub(crate) fn run_update() -> Result<()> {
    let current = SemVer::parse(CURRENT_VERSION_STR)
        .ok_or_else(|| miette::miette!("Invalid package version '{CURRENT_VERSION_STR}'"))?;

    println!("Checking for FrameAssembly updates (currently: v{current})...");
    let latest = check_latest_version()?;
    if current >= latest {
        println!("FrameAssembly {current} is already up to date.");
        return Ok(());
    }

    println!("New release available: v{current} -> v{latest}");
    let probe = probe_toolchain();
    if probe.is_ready() {
        return update_via_cargo(&probe, latest);
    }
    update_via_prebuilt_release(latest)
}

/// Checks GitHub `/releases/latest` redirect first, falling back to Crates.io sparse index.
fn check_latest_version() -> Result<SemVer> {
    let github_error = match resolve_effective_url(RELEASES_LATEST_URL) {
        Ok(url) => match parse_version_from_release_url(&url) {
            Some(version) => return Ok(version),
            None => format!("unexpected redirect target '{url}'"),
        },
        Err(error) => error,
    };
    let body = fetch_text(CRATES_SPARSE_INDEX_URL).map_err(|error| {
        miette::miette!(
            "Unable to check for updates (GitHub: {github_error}; Crates.io index: {error})"
        )
    })?;
    parse_highest_crates_index_version(&body).ok_or_else(|| {
        miette::miette!(
            "Unable to determine latest version (GitHub: {github_error}; Crates.io index had no non-yanked stable release)"
        )
    })
}

/// Extracts `SemVer` from a resolved `/releases/tag/vX.Y.Z` URL.
fn parse_version_from_release_url(url: &str) -> Option<SemVer> {
    let (_, after_tag) = url
        .trim()
        .trim_end_matches('/')
        .split_once("/releases/tag/")?;
    let tag_segment = after_tag.split(['/', '?', '#']).next().unwrap_or(after_tag);
    SemVer::parse(tag_segment.strip_prefix(['v', 'V']).unwrap_or(tag_segment))
}

/// Parses the highest non-yanked stable `"vers"` entry from Crates.io sparse-index NDJSON.
fn parse_highest_crates_index_version(ndjson: &str) -> Option<SemVer> {
    ndjson
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(parse_crates_index_line)
        .filter_map(|(version, is_yanked)| (!is_yanked).then_some(version))
        .max()
}

/// Extracts top-level `"vers"` and `"yanked"` fields from one Crates.io index JSON line.
fn parse_crates_index_line(line: &str) -> Option<(SemVer, bool)> {
    let bytes = line.as_bytes();
    let mut index = 0usize;
    let skip_whitespace = |cursor: &mut usize| {
        while bytes.get(*cursor).is_some_and(u8::is_ascii_whitespace) {
            *cursor += 1;
        }
    };
    let scan_json_string = |cursor: &mut usize| -> Option<&str> {
        (bytes.get(*cursor) == Some(&b'"')).then_some(())?;
        *cursor += 1;
        let start = *cursor;
        while let Some(&byte) = bytes.get(*cursor) {
            if byte == b'\\' {
                *cursor += 2;
            } else if byte == b'"' {
                let text = std::str::from_utf8(&bytes[start..*cursor]).ok()?;
                *cursor += 1;
                return Some(text);
            } else {
                *cursor += 1;
            }
        }
        None
    };
    skip_whitespace(&mut index);
    (bytes.get(index) == Some(&b'{')).then_some(())?;
    index += 1;
    let (mut version, mut yanked) = (None, false);
    loop {
        skip_whitespace(&mut index);
        match bytes.get(index)? {
            b'}' => break,
            b',' => index += 1,
            b'"' => {
                let key = scan_json_string(&mut index)?;
                skip_whitespace(&mut index);
                (bytes.get(index) == Some(&b':')).then_some(())?;
                index += 1;
                skip_whitespace(&mut index);
                let is_delimiter = |pos: usize| {
                    bytes.get(pos).is_none_or(|byte| {
                        matches!(byte, b',' | b'}' | b']') || byte.is_ascii_whitespace()
                    })
                };
                if key == "vers" && bytes.get(index) == Some(&b'"') {
                    version = SemVer::parse(scan_json_string(&mut index)?);
                } else if key == "yanked"
                    && bytes.get(index..index + 4) == Some(b"true")
                    && is_delimiter(index + 4)
                {
                    (yanked, index) = (true, index + 4);
                } else if key == "yanked"
                    && bytes.get(index..index + 5) == Some(b"false")
                    && is_delimiter(index + 5)
                {
                    (yanked, index) = (false, index + 5);
                } else {
                    let mut depth = 0usize;
                    while let Some(&byte) = bytes.get(index) {
                        if byte == b'"' {
                            scan_json_string(&mut index)?;
                        } else if matches!(byte, b'{' | b'[') {
                            (depth, index) = (depth + 1, index + 1);
                        } else if matches!(byte, b'}' | b']') && depth > 0 {
                            (depth, index) = (depth - 1, index + 1);
                            if depth == 0 {
                                break;
                            }
                        } else if depth == 0
                            && (matches!(byte, b',' | b'}' | b']') || byte.is_ascii_whitespace())
                        {
                            break;
                        } else {
                            index += 1;
                        }
                    }
                }
            }
            _ => return None,
        }
    }
    version.map(|parsed_version| (parsed_version, yanked))
}

/// Resolves `CARGO_HOME` from `CARGO_HOME` env or `<home>/.cargo`.
fn resolve_cargo_home_from(cargo_home: Option<&OsStr>, home: Option<&Path>) -> Option<PathBuf> {
    cargo_home
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|home_dir| home_dir.join(".cargo")))
}

/// Returns the user's home directory from OS environment variables.
fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(profile_dir) = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(profile_dir));
    }
    #[cfg(windows)]
    if let (Some(home_drive), Some(home_path)) =
        (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
    {
        let mut combined_home = home_drive;
        combined_home.push(home_path);
        if !combined_home.is_empty() {
            return Some(PathBuf::from(combined_home));
        }
    }
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Builds a child `PATH` with `cargo_bin` prepended so `rustup` shims shadow older `rustc`.
fn build_prepended_path(cargo_bin: Option<&Path>, current_path: Option<&OsStr>) -> OsString {
    let mut directories: Vec<PathBuf> = cargo_bin.map(Path::to_path_buf).into_iter().collect();
    if let Some(existing) = current_path {
        directories.extend(std::env::split_paths(existing).filter(|entry| {
            !cargo_bin.is_some_and(|cargo_dir| paths_equivalent(entry, cargo_dir))
        }));
    }
    std::env::join_paths(directories)
        .unwrap_or_else(|_| current_path.map(OsStr::to_os_string).unwrap_or_default())
}

/// Compares two directory paths (case-insensitively on Windows).
fn paths_equivalent(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        left == right
            || left
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(right.to_string_lossy().trim_end_matches(['\\', '/']))
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

/// Searches `search_path` for an executable named `stem`.
fn find_executable(stem: &str, search_path: &OsStr) -> Option<PathBuf> {
    let executable_name = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };
    std::env::split_paths(search_path)
        .map(|directory| directory.join(&executable_name))
        .find(|candidate| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::metadata(candidate).is_ok_and(|metadata| {
                    metadata.is_file() && (metadata.permissions().mode() & 0o111 != 0)
                })
            }
            #[cfg(not(unix))]
            candidate.is_file()
        })
}

/// Probes `cargo` and `rustc` readiness without invoking external installers.
fn probe_toolchain() -> ToolchainProbe {
    let cargo_env = std::env::var_os("CARGO_HOME");
    let home = user_home_dir();
    let cargo_bin = resolve_cargo_home_from(cargo_env.as_deref(), home.as_deref())
        .map(|home_dir| home_dir.join("bin"));
    let child_path =
        build_prepended_path(cargo_bin.as_deref(), std::env::var_os("PATH").as_deref());
    let rustc_version = find_executable("rustc", &child_path).and_then(|rustc_path| {
        let output = Command::new(rustc_path)
            .arg("--version")
            .env("PATH", &child_path)
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| parse_rustc_version_output(&String::from_utf8_lossy(&output.stdout)))
            .flatten()
    });
    ToolchainProbe {
        cargo_exe: find_executable("cargo", &child_path),
        cargo_bin,
        child_path,
        rustc_version,
    }
}

/// Parses `rustc X.Y.Z` output (stripping pre-release/commit suffixes).
fn parse_rustc_version_output(stdout: &str) -> Option<SemVer> {
    SemVer::parse(stdout.split_whitespace().nth(1)?.split(['-', '+']).next()?)
}

/// Builds `cargo install` arguments pinned to `--locked --force --version <latest>`,
/// optionally targeting an isolated staging `--root` directory on Windows.
fn build_cargo_install_args(latest: SemVer, stage_root: Option<&Path>) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("install"),
        OsString::from("--locked"),
        OsString::from("--force"),
        OsString::from("--version"),
        OsString::from(latest.to_string()),
    ];
    if let Some(root) = stage_root {
        args.push(OsString::from("--root"));
        args.push(root.as_os_str().to_os_string());
    }
    args.push(OsString::from("frameassembly"));
    args
}

/// Installs the update via `cargo install --locked --force --version <latest>`, falling back
/// directly to the SHA-256-verified prebuilt GitHub Release archive if `cargo install` fails,
/// and de-shadowing any user-writable binary outside `${CARGO_HOME}/bin`.
fn update_via_cargo(probe: &ToolchainProbe, latest: SemVer) -> Result<()> {
    let cargo = probe
        .cargo_exe
        .as_deref()
        .ok_or_else(|| miette::miette!("cargo not found"))?;
    let cargo_bin = probe
        .cargo_bin
        .as_deref()
        .ok_or_else(|| miette::miette!("CARGO_HOME/bin not found"))?;
    let current_exe = std::env::current_exe().ok();
    let in_cargo_bin = current_exe
        .as_deref()
        .and_then(Path::parent)
        .is_some_and(|parent_dir| {
            paths_equivalent(parent_dir, cargo_bin)
                || matches!(
                    (fs::canonicalize(parent_dir), fs::canonicalize(cargo_bin)),
                    (Ok(left), Ok(right)) if paths_equivalent(&left, &right)
                )
        });

    #[cfg(windows)]
    let stage_root = if in_cargo_bin {
        Some(TempWorkDir::new("cargo_root")?)
    } else {
        None
    };
    #[cfg(not(windows))]
    let stage_root: Option<TempWorkDir> = None;

    let cargo_args = build_cargo_install_args(
        latest,
        stage_root.as_ref().map(|work_dir| work_dir.0.as_path()),
    );

    println!(
        "Updating via Cargo ({} install --locked --force --version {latest} frameassembly)...",
        cargo.display()
    );
    let status = Command::new(cargo)
        .args(&cargo_args)
        .env("PATH", &probe.child_path)
        .status();
    if !status
        .as_ref()
        .is_ok_and(|exit_status| exit_status.success())
    {
        let error_detail = match status {
            Ok(exit_status) => format!("'cargo install' exited with {exit_status}"),
            Err(io_error) => format!("failed to launch cargo: {io_error}"),
        };
        eprintln!(
            "Warning: {error_detail}; falling back to verified prebuilt GitHub Release binary."
        );
        return update_via_prebuilt_release(latest);
    }

    let built_binary = match &stage_root {
        Some(root) => root.0.join("bin").join(BIN_NAME),
        None => cargo_bin.join(BIN_NAME),
    };
    if stage_root.is_some()
        && let Some(current_binary) = &current_exe
    {
        if !built_binary.is_file() {
            return Err(miette::miette!(
                "Cargo completed without producing staged binary at {}",
                built_binary.display()
            ));
        }
        atomic_replace_binary(&built_binary, current_binary).map_err(|replace_error| {
            miette::miette!(
                "Failed to replace {}: {replace_error}",
                current_binary.display()
            )
        })?;
    } else if !in_cargo_bin
        && let Some(current_binary) = &current_exe
        && built_binary.is_file()
    {
        match atomic_replace_binary(&built_binary, current_binary) {
            Ok(()) => println!(
                "Synchronized active binary {} from {}.",
                current_binary.display(),
                built_binary.display()
            ),
            Err(replace_error) if replace_error.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "Note: updated binary installed to {}, but {} is not user-writable and may shadow it.",
                    built_binary.display(),
                    current_binary.display()
                );
            }
            Err(replace_error) => eprintln!(
                "Warning: updated {} but could not de-shadow {}: {replace_error}",
                built_binary.display(),
                current_binary.display()
            ),
        }
    }
    println!("Successfully updated frameassembly to v{latest} via Cargo.");
    Ok(())
}

/// Maps `(os, arch)` to the published GitHub Release archive name.
fn release_archive_name_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("frameassembly-linux-x64.tar.gz"),
        ("linux", "aarch64") => Some("frameassembly-linux-arm64.tar.gz"),
        ("macos", "x86_64") => Some("frameassembly-macos-x64.tar.gz"),
        ("macos", "aarch64") => Some("frameassembly-macos-arm64.tar.gz"),
        ("windows", "x86_64") => Some("frameassembly-windows-x64.zip"),
        ("windows", "aarch64") => Some("frameassembly-windows-arm64.zip"),
        _ => None,
    }
}

/// Downloads, SHA-256-verifies fail-closed, extracts, and atomically installs a GitHub Release.
fn update_via_prebuilt_release(latest: SemVer) -> Result<()> {
    let archive_name = release_archive_name_for(std::env::consts::OS, std::env::consts::ARCH)
        .ok_or_else(|| {
            miette::miette!(
                "No prebuilt release for {}/{}; update via 'cargo install frameassembly'.",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
    let target_exe = std::env::current_exe().into_diagnostic()?;
    let release_base = format!("{RELEASES_DOWNLOAD_BASE}/v{latest}");
    let work_dir = TempWorkDir::new("update")?;
    let (sums_path, archive_path, extract_dir) = (
        work_dir.0.join("SHA256SUMS.txt"),
        work_dir.0.join(archive_name),
        work_dir.0.join("extract"),
    );
    fs::create_dir_all(&extract_dir).into_diagnostic()?;

    println!("Downloading SHA256SUMS.txt for v{latest}...");
    download_file(&format!("{release_base}/SHA256SUMS.txt"), &sums_path)
        .map_err(|download_error| miette::miette!("{download_error}"))?;
    let sums_text = fs::read_to_string(&sums_path).into_diagnostic()?;

    println!("Downloading {archive_name}...");
    download_file(&format!("{release_base}/{archive_name}"), &archive_path)
        .map_err(|download_error| miette::miette!("{download_error}"))?;
    verify_file_sha256(&archive_path, archive_name, &sums_text)?;
    println!("Verified SHA-256 checksum for {archive_name}.");

    extract_archive(&archive_path, &extract_dir)?;
    let extracted_bin = find_file_recursive(&extract_dir, BIN_NAME)
        .ok_or_else(|| miette::miette!("Archive {archive_name} did not contain '{BIN_NAME}'"))?;

    #[cfg(target_os = "macos")]
    let _ = Command::new("xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(&extracted_bin)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    atomic_replace_binary(&extracted_bin, &target_exe).map_err(|replace_error| {
        if replace_error.kind() == io::ErrorKind::PermissionDenied
            && target_exe == Path::new("/usr/bin/frameassembly")
        {
            let deb_filename = if cfg!(target_arch = "aarch64") {
                "frameassembly_arm64.deb"
            } else {
                "frameassembly_amd64.deb"
            };
            miette::miette!(
                "Permission denied updating /usr/bin/frameassembly ({replace_error}). If installed via .deb, run:\n  curl -fsSLo ./{deb_filename} {RELEASES_DOWNLOAD_BASE}/v{latest}/{deb_filename} && sudo apt install -y ./{deb_filename} && rm -f ./{deb_filename}"
            )
        } else if replace_error.kind() == io::ErrorKind::PermissionDenied {
            miette::miette!(
                "Permission denied replacing {} ({replace_error}). Re-run with write permissions or use your package manager.",
                target_exe.display()
            )
        } else {
            miette::miette!("Failed to replace {}: {replace_error}", target_exe.display())
        }
    })?;

    refresh_existing_completions(&extract_dir);
    println!(
        "Successfully updated frameassembly to v{latest} at {}.",
        target_exe.display()
    );
    Ok(())
}

/// Parses the lowercase hex SHA-256 digest for `filename` from `SHA256SUMS.txt`.
fn parse_sha256_sums(sums_text: &str, filename: &str) -> Option<String> {
    sums_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let (hash, raw_filename) = (parts.next()?, parts.next()?);
            let is_valid_hash =
                hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
            let basename = raw_filename
                .trim_start_matches('*')
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(raw_filename);
            (is_valid_hash && basename == filename).then(|| hash.to_ascii_lowercase())
        })
}

/// Verifies `file_path` fail-closed against `archive_name` in `sums_text` via `sha2::Sha256`.
fn verify_file_sha256(file_path: &Path, archive_name: &str, sums_text: &str) -> Result<()> {
    let expected = parse_sha256_sums(sums_text, archive_name).ok_or_else(|| {
        miette::miette!("No SHA-256 entry found for '{archive_name}' in SHA256SUMS.txt")
    })?;
    let mut reader = BufReader::new(File::open(file_path).into_diagnostic()?);
    let (mut hasher, mut buffer) = (Sha256::new(), [0u8; 65536]);
    loop {
        let bytes_read = reader.read(&mut buffer).into_diagnostic()?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    let mut actual = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(actual, "{byte:02x}");
    }
    if actual != expected {
        return Err(miette::miette!(
            "SHA-256 verification failed for {archive_name}: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

/// Stages `src_bin` into a sibling temp file (`sync_all` durable) and atomically replaces `target_exe`.
fn atomic_replace_binary(src_bin: &Path, target_exe: &Path) -> io::Result<()> {
    let parent_dir = target_exe
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "executable has no parent"))?;
    let sequence_id = TEMP_WORK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staged_path = parent_dir.join(format!(
        ".frameassembly.update.{}.{sequence_id}.tmp",
        std::process::id()
    ));
    let _ = fs::remove_file(&staged_path);
    let write_result = (|| -> io::Result<()> {
        let mut reader = File::open(src_bin)?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged_path)?;
        io::copy(&mut reader, &mut writer)?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(io_error) = write_result {
        let _ = fs::remove_file(&staged_path);
        return Err(io_error);
    }
    #[cfg(unix)]
    let replace_result = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))
            .and_then(|()| fs::rename(&staged_path, target_exe))
    };
    #[cfg(windows)]
    let replace_result = (|| -> io::Result<()> {
        let backup_path = parent_dir.join("frameassembly.exe.old");
        let _ = fs::remove_file(&backup_path);
        let moved_backup = if target_exe.exists() {
            fs::rename(target_exe, &backup_path)?;
            true
        } else {
            false
        };
        match fs::rename(&staged_path, target_exe) {
            Ok(()) => {
                if moved_backup {
                    let _ = fs::remove_file(&backup_path);
                }
                Ok(())
            }
            Err(io_error) => {
                if moved_backup {
                    let _ = fs::rename(&backup_path, target_exe);
                }
                Err(io_error)
            }
        }
    })();
    if replace_result.is_err() {
        let _ = fs::remove_file(&staged_path);
    }
    replace_result
}

/// Recursively locates `target_name` inside `root`.
fn find_file_recursive(root: &Path, target_name: &str) -> Option<PathBuf> {
    let direct = root.join(target_name);
    if direct.is_file() {
        return Some(direct);
    }
    for entry in fs::read_dir(root).ok()?.flatten() {
        let entry_path = entry.path();
        if entry_path.is_dir()
            && let Some(found) = find_file_recursive(&entry_path, target_name)
        {
            return Some(found);
        }
    }
    None
}

/// Refreshes existing Bash/Zsh/Fish/PowerShell completion scripts strictly from a SHA-256-verified
/// extracted release archive without creating new completion files.
fn refresh_existing_completions(extract_dir: &Path) {
    let (mut updated_count, mut seen_paths) = (0usize, HashSet::new());
    for (source_name, destination) in existing_completion_targets() {
        if !seen_paths
            .insert(fs::canonicalize(&destination).unwrap_or_else(|_| destination.clone()))
        {
            continue;
        }
        let bytes =
            find_file_recursive(extract_dir, source_name).and_then(|path| fs::read(path).ok());
        if let Some(content) = bytes
            && let Some(parent_dir) = destination.parent()
        {
            let sequence_id = TEMP_WORK_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_path = parent_dir.join(format!(
                ".frameassembly.comp.{}.{sequence_id}.tmp",
                std::process::id()
            ));
            let write_result = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .and_then(|mut file| {
                    file.write_all(&content)?;
                    file.sync_all()
                })
                .and_then(|()| fs::rename(&temp_path, &destination));
            if write_result.is_ok() {
                updated_count += 1;
            } else {
                let _ = fs::remove_file(&temp_path);
            }
        }
    }
    if updated_count > 0 {
        println!("Refreshed {updated_count} shell completion file(s).");
    }
}

/// Collects existing completion file paths on disk eligible for refresh.
fn existing_completion_targets() -> Vec<(&'static str, PathBuf)> {
    let powershell_name = "frameassembly.ps1";
    let mut targets = Vec::new();
    let home = user_home_dir();
    #[cfg(not(windows))]
    {
        let (bash_name, zsh_name, fish_name) =
            ("frameassembly.bash", "_frameassembly", "frameassembly.fish");
        if let Some(home_dir) = &home {
            let env_path_or = |env_key, fallback: &str| {
                std::env::var_os(env_key)
                    .filter(|value| !value.is_empty())
                    .map_or_else(|| home_dir.join(fallback), PathBuf::from)
            };
            let (xdg_data_home, xdg_config_home, zdotdir) = (
                env_path_or("XDG_DATA_HOME", ".local/share"),
                env_path_or("XDG_CONFIG_HOME", ".config"),
                env_path_or("ZDOTDIR", ""),
            );
            targets.push((
                bash_name,
                xdg_data_home.join("bash-completion/completions/frameassembly"),
            ));
            targets.push((zsh_name, zdotdir.join(".zfunc/_frameassembly")));
            targets.push((
                zsh_name,
                xdg_data_home.join("zsh/site-functions/_frameassembly"),
            ));
            targets.push((
                fish_name,
                xdg_config_home.join("fish/completions/frameassembly.fish"),
            ));
            targets.push((
                powershell_name,
                xdg_config_home.join("powershell/frameassembly.ps1"),
            ));
        }
        targets.push((
            bash_name,
            PathBuf::from("/opt/homebrew/share/bash-completion/completions/frameassembly"),
        ));
        targets.push((
            bash_name,
            PathBuf::from("/usr/local/share/bash-completion/completions/frameassembly"),
        ));
        targets.push((
            zsh_name,
            PathBuf::from("/opt/homebrew/share/zsh/site-functions/_frameassembly"),
        ));
        targets.push((
            zsh_name,
            PathBuf::from("/usr/local/share/zsh/site-functions/_frameassembly"),
        ));
        targets.push((
            fish_name,
            PathBuf::from("/opt/homebrew/share/fish/vendor_completions.d/frameassembly.fish"),
        ));
        targets.push((
            fish_name,
            PathBuf::from("/usr/local/share/fish/vendor_completions.d/frameassembly.fish"),
        ));
    }
    #[cfg(windows)]
    {
        if let Ok(executable_path) = std::env::current_exe()
            && let Some(parent_dir) = executable_path.parent()
        {
            targets.push((
                powershell_name,
                parent_dir.join("completions\\frameassembly.ps1"),
            ));
        }
        if let Some(local_app_data) =
            std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty())
        {
            targets.push((
                powershell_name,
                PathBuf::from(local_app_data)
                    .join("Programs\\FrameAssembly\\completions\\frameassembly.ps1"),
            ));
        }
        if let Some(home_dir) = &home {
            targets.push((
                powershell_name,
                home_dir.join("Documents\\PowerShell\\frameassembly.ps1"),
            ));
            targets.push((
                powershell_name,
                home_dir.join("Documents\\WindowsPowerShell\\frameassembly.ps1"),
            ));
        }
    }
    targets
        .into_iter()
        .filter(|(_, path)| path.is_file())
        .collect()
}

/// Returns a `System32` tool path on Windows (`SystemRoot\System32\<name>`).
#[cfg(windows)]
fn windows_sys32_tool(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from("C:\\Windows"));
    PathBuf::from(root).join("System32").join(name)
}

/// Extracts the `Location:` redirect URL from `wget --server-response` stderr output.
fn parse_wget_location_header(stderr: &str) -> Option<String> {
    stderr.lines().find_map(|line| {
        let trimmed = line.trim();
        let (name, value) = trimmed.split_once(':')?;
        if name.eq_ignore_ascii_case("location") {
            let target = value.split_whitespace().next()?;
            (!target.is_empty()).then(|| target.to_string())
        } else {
            None
        }
    })
}

/// Executes `curl` with `args`, falling back to `wget` on Unix (when present on `PATH`) or
/// PowerShell on Windows when `curl` fails.
fn curl_or_fallback(
    args: &[&OsStr],
    unix_wget_fallback: impl FnOnce(&Path) -> std::result::Result<String, String>,
    ps_fallback: impl FnOnce() -> String,
) -> std::result::Result<String, String> {
    #[cfg(not(windows))]
    let curl = std::env::var_os("PATH")
        .and_then(|path_value| find_executable("curl", &path_value))
        .unwrap_or_else(|| PathBuf::from("curl"));
    #[cfg(windows)]
    let curl = std::env::var_os("PATH")
        .and_then(|path_value| find_executable("curl", &path_value))
        .unwrap_or_else(|| windows_sys32_tool("curl.exe"));

    let curl_error = match Command::new(curl).args(args).output() {
        Ok(output) if output.status.success() => {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        Ok(output) => format!(
            "curl exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(io_error) => format!("failed to run curl: {io_error}"),
    };
    #[cfg(windows)]
    {
        let _ = unix_wget_fallback;
        run_powershell(&ps_fallback()).map_err(|ps_error| format!("{curl_error}; {ps_error}"))
    }
    #[cfg(not(windows))]
    {
        let _ = ps_fallback;
        if let Some(wget) =
            std::env::var_os("PATH").and_then(|path_value| find_executable("wget", &path_value))
        {
            return unix_wget_fallback(&wget)
                .map_err(|wget_error| format!("{curl_error}; {wget_error}"));
        }
        Err(curl_error)
    }
}

/// Runs a PowerShell TLS 1.2+ fallback snippet on Windows.
#[cfg(windows)]
fn run_powershell(body: &str) -> std::result::Result<String, String> {
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; {body}"
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|io_error| format!("failed to run powershell: {io_error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Resolves the final effective redirect URL for `url` over HTTPS/TLS 1.2+ with bounded timeouts.
fn resolve_effective_url(url: &str) -> std::result::Result<String, String> {
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let args = [
        "--proto",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
        "-fsSLI",
        "-o",
        null_device,
        "-w",
        "%{url_effective}",
        url,
    ]
    .map(OsStr::new);
    let output = curl_or_fallback(
        &args,
        |wget| {
            let wget_output = Command::new(wget)
                .args([
                    "--https-only",
                    "--secure-protocol=TLSv1_2",
                    "--timeout=120",
                    "--max-redirect=0",
                    "--server-response",
                    "--spider",
                    url,
                ])
                .output()
                .map_err(|io_error| format!("failed to run wget: {io_error}"))?;
            let stderr = String::from_utf8_lossy(&wget_output.stderr);
            parse_wget_location_header(&stderr)
                .ok_or_else(|| format!("wget did not return a Location header: {}", stderr.trim()))
        },
        || {
            let escaped_url = url.replace('\'', "''");
            format!(
                "try{{$r=Invoke-WebRequest -Uri '{escaped_url}' -TimeoutSec 120 -MaximumRedirection 0 -UseBasicParsing -ErrorAction Stop;if($r.Headers['Location']){{Write-Output $r.Headers['Location']}}}}catch{{$h=$_.Exception.Response.Headers;if($h){{$l=$h['Location'];if(-not $l -and $h.Location){{$l=$h.Location.ToString()}};if($l){{Write-Output $l}}}}}}"
            )
        },
    )?;
    let trimmed_url = output.trim();
    if trimmed_url.is_empty() {
        Err("empty redirect URL".into())
    } else {
        Ok(trimmed_url.to_string())
    }
}

/// Fetches UTF-8 text from `url` over HTTPS/TLS 1.2+ via `curl` (with Unix `wget` or Windows PowerShell fallback).
fn fetch_text(url: &str) -> std::result::Result<String, String> {
    let args = [
        "--proto",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
        "-fsSL",
        url,
    ]
    .map(OsStr::new);
    curl_or_fallback(
        &args,
        |wget| {
            let wget_output = Command::new(wget)
                .args([
                    "--https-only",
                    "--secure-protocol=TLSv1_2",
                    "--timeout=120",
                    "-qO-",
                    url,
                ])
                .output()
                .map_err(|io_error| format!("failed to run wget: {io_error}"))?;
            if wget_output.status.success() {
                Ok(String::from_utf8_lossy(&wget_output.stdout).into_owned())
            } else {
                Err(format!(
                    "wget exited with {}: {}",
                    wget_output.status,
                    String::from_utf8_lossy(&wget_output.stderr).trim()
                ))
            }
        },
        || {
            format!(
                "(Invoke-WebRequest -Uri '{}' -TimeoutSec 120 -UseBasicParsing -ErrorAction Stop).Content",
                url.replace('\'', "''")
            )
        },
    )
}

/// Downloads `url` over HTTPS/TLS 1.2+ to `dest` via `curl` (with Unix `wget` or Windows PowerShell fallback).
fn download_file(url: &str, dest: &Path) -> std::result::Result<(), String> {
    let args = [
        OsStr::new("--proto"),
        OsStr::new("=https"),
        OsStr::new("--tlsv1.2"),
        OsStr::new("--connect-timeout"),
        OsStr::new("15"),
        OsStr::new("--max-time"),
        OsStr::new("120"),
        OsStr::new("-fsSL"),
        OsStr::new(url),
        OsStr::new("-o"),
        dest.as_os_str(),
    ];
    curl_or_fallback(
        &args,
        |wget| {
            let wget_output = Command::new(wget)
                .args([
                    OsStr::new("--https-only"),
                    OsStr::new("--secure-protocol=TLSv1_2"),
                    OsStr::new("--timeout=120"),
                    OsStr::new("-qO"),
                    dest.as_os_str(),
                    OsStr::new(url),
                ])
                .output()
                .map_err(|io_error| format!("failed to run wget: {io_error}"))?;
            if wget_output.status.success() {
                Ok(String::new())
            } else {
                Err(format!(
                    "wget exited with {}: {}",
                    wget_output.status,
                    String::from_utf8_lossy(&wget_output.stderr).trim()
                ))
            }
        },
        || {
            format!(
                "Invoke-WebRequest -Uri '{}' -OutFile '{}' -TimeoutSec 120 -UseBasicParsing -ErrorAction Stop",
                url.replace('\'', "''"),
                dest.to_string_lossy().replace('\'', "''")
            )
        },
    )?;
    Ok(())
}

/// Extracts `.tar.gz` on Unix or `.zip` via `System32\tar.exe` / PowerShell (`-LiteralPath`) on Windows.
fn extract_archive(archive: &Path, dest_dir: &Path) -> Result<()> {
    #[cfg(not(windows))]
    let output = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .into_diagnostic()?;
    #[cfg(windows)]
    let output = {
        let tar = windows_sys32_tool("tar.exe");
        if tar.is_file()
            && let Ok(tar_output) = Command::new(tar)
                .arg("-xf")
                .arg(archive)
                .arg("-C")
                .arg(dest_dir)
                .output()
            && tar_output.status.success()
        {
            return Ok(());
        }
        let (escaped_archive, escaped_dest) = (
            archive.to_string_lossy().replace('\'', "''"),
            dest_dir.to_string_lossy().replace('\'', "''"),
        );
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Expand-Archive -LiteralPath '{escaped_archive}' -DestinationPath '{escaped_dest}' -Force"
                ),
            ])
            .output()
            .into_diagnostic()?
    };
    if !output.status.success() {
        return Err(miette::miette!(
            "Failed to extract {}: {}",
            archive.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Unit tests for `SemVer`, release URLs, Crates.io index, SHA-256 verification, and `CARGO_HOME`.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Verifies strict `SemVer` parsing, ordering, and pre-release rejection.
    #[test]
    fn test_semver_parse_and_ordering() {
        assert!(SemVer::parse("3.1.2") < SemVer::parse("3.2.0"));
        assert!(SemVer::parse("3.2.0") < SemVer::parse("3.10.0"));
        assert_eq!(SemVer::parse("3.2.0").unwrap().to_string(), "3.2.0");
        for bad in ["v3.2.0", "3.2.0-rc.1", "3.2", "3.2.0.1", ""] {
            assert!(SemVer::parse(bad).is_none());
        }
    }

    /// Verifies `/releases/tag/vX.Y.Z` URL extraction.
    #[test]
    fn test_parse_version_from_release_url() {
        let releases_base = "https://github.com/SteveWinschel/FrameAssembly/releases";
        assert_eq!(
            parse_version_from_release_url(&format!("{releases_base}/tag/v3.2.0")),
            SemVer::parse("3.2.0")
        );
        assert_eq!(
            parse_version_from_release_url(&format!("{releases_base}/tag/3.2.1/\n")),
            SemVer::parse("3.2.1")
        );
        assert_eq!(
            parse_version_from_release_url(&format!("{releases_base}/latest")),
            None
        );
        assert_eq!(
            parse_version_from_release_url(&format!("{releases_base}/tag/v3.3.0-beta.1")),
            None
        );
    }

    /// Verifies Crates.io sparse-index NDJSON parsing ignores yanked and pre-release entries.
    #[test]
    fn test_parse_highest_crates_index_version() {
        let ndjson = concat!(
            r#"{"name":"frameassembly","vers":"3.1.0","deps":[],"yanked":false}"#,
            "\n",
            r#"{"name":"frameassembly","vers":"3.2.0","deps":[{"name":"sha2","req":"^0.11.0","yanked":true}],"yanked":false}"#,
            "\n",
            r#"{"name":"frameassembly","vers":"3.3.0","deps":[],"yanked":true}"#,
            "\n",
            r#"{"name":"frameassembly","vers":"3.4.0-rc.1","deps":[],"yanked":false}"#,
            "\n"
        );
        assert_eq!(
            parse_highest_crates_index_version(ndjson),
            SemVer::parse("3.2.0")
        );
        assert_eq!(
            parse_highest_crates_index_version(
                r#"{"name":"frameassembly","vers":"3.2.0","deps":[],"yanked":true}"#
            ),
            None
        );
    }

    /// Verifies `SHA256SUMS.txt` matching and fail-closed verification via `sha2::Digest`.
    #[test]
    fn test_sha256_sums_parsing_and_verification_pass_fail() {
        let work_dir = TempWorkDir::new("sha_test").expect("temp dir");
        let archive_name = "frameassembly-linux-x64.tar.gz";
        let archive_path = work_dir.0.join(archive_name);
        let data = b"frameassembly deterministic release payload";
        fs::write(&archive_path, data).expect("write");
        let mut expected_digest = String::with_capacity(64);
        for byte in Sha256::digest(data) {
            let _ = write!(expected_digest, "{byte:02x}");
        }
        let sums = format!(
            "{}  other.tar.gz\n{}  ./dist/{archive_name}\n",
            "0".repeat(64),
            expected_digest.to_ascii_uppercase()
        );
        assert_eq!(
            parse_sha256_sums(&sums, archive_name),
            Some(expected_digest)
        );
        assert!(verify_file_sha256(&archive_path, archive_name, &sums).is_ok());
        assert!(
            verify_file_sha256(
                &archive_path,
                archive_name,
                &format!("{}  {archive_name}\n", "f".repeat(64))
            )
            .unwrap_err()
            .to_string()
            .contains("SHA-256 verification failed")
        );
        assert!(
            verify_file_sha256(&archive_path, "missing.tar.gz", &sums)
                .unwrap_err()
                .to_string()
                .contains("No SHA-256 entry found")
        );
    }

    /// Verifies `CARGO_HOME` detection, `PATH` prepending, archive mapping, and `rustc` parsing.
    #[test]
    fn test_cargo_home_path_and_platform_helpers() {
        let user_home = Path::new("/home/alice");
        assert_eq!(
            resolve_cargo_home_from(Some(OsStr::new("/opt/cargo")), Some(user_home)),
            Some(PathBuf::from("/opt/cargo"))
        );
        assert_eq!(
            resolve_cargo_home_from(Some(OsStr::new("")), Some(user_home)),
            Some(PathBuf::from("/home/alice/.cargo"))
        );
        assert_eq!(
            resolve_cargo_home_from(None, Some(user_home)),
            Some(PathBuf::from("/home/alice/.cargo"))
        );
        assert_eq!(resolve_cargo_home_from(None, None), None);
        let cargo_bin = Path::new("/home/alice/.cargo/bin");
        let joined_path =
            std::env::join_paths(["/usr/bin", "/home/alice/.cargo/bin"]).expect("join");
        let directories: Vec<PathBuf> =
            std::env::split_paths(&build_prepended_path(Some(cargo_bin), Some(&joined_path)))
                .collect();
        assert_eq!(directories.first().map(PathBuf::as_path), Some(cargo_bin));
        assert_eq!(
            directories
                .iter()
                .filter(|path| path.as_path() == cargo_bin)
                .count(),
            1
        );
        for (os_name, arch_name, expected_archive) in [
            ("linux", "x86_64", "frameassembly-linux-x64.tar.gz"),
            ("linux", "aarch64", "frameassembly-linux-arm64.tar.gz"),
            ("macos", "x86_64", "frameassembly-macos-x64.tar.gz"),
            ("macos", "aarch64", "frameassembly-macos-arm64.tar.gz"),
            ("windows", "x86_64", "frameassembly-windows-x64.zip"),
            ("windows", "aarch64", "frameassembly-windows-arm64.zip"),
        ] {
            assert_eq!(
                release_archive_name_for(os_name, arch_name),
                Some(expected_archive)
            );
        }
        assert_eq!(release_archive_name_for("freebsd", "x86_64"), None);
        assert_eq!(
            parse_rustc_version_output("rustc 1.89.0 (29483883e 2025-08-04)"),
            Some(MIN_RUST_VERSION)
        );
        assert_eq!(
            parse_rustc_version_output("rustc 1.100.0-nightly (0ef1bc386 2026-11-09)"),
            SemVer::parse("1.100.0")
        );
    }

    /// Verifies Cargo install args include `--locked --force --version <latest>` (plus optional `--root`),
    /// `wget` Location header parsing, `0o700` `TempWorkDir`, and synced atomic swaps.
    #[test]
    fn test_hardened_cargo_args_temp_dir_wget_and_atomic_replace() {
        let target_version = SemVer::parse("3.6.0").expect("valid semver");
        let args: Vec<String> = build_cargo_install_args(target_version, None)
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "install",
                "--locked",
                "--force",
                "--version",
                "3.6.0",
                "frameassembly"
            ]
        );

        let staged_root = Path::new("/tmp/stage_root");
        let root_args: Vec<String> = build_cargo_install_args(target_version, Some(staged_root))
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            root_args,
            vec![
                "install",
                "--locked",
                "--force",
                "--version",
                "3.6.0",
                "--root",
                "/tmp/stage_root",
                "frameassembly"
            ]
        );

        let wget_stderr = "  HTTP/1.1 302 Found\n  Location: https://github.com/SteveWinschel/FrameAssembly/releases/tag/v3.2.1 [following]\n";
        assert_eq!(
            parse_wget_location_header(wget_stderr).as_deref(),
            Some("https://github.com/SteveWinschel/FrameAssembly/releases/tag/v3.2.1")
        );

        let work_dir = TempWorkDir::new("hardened").expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&work_dir.0)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "TempWorkDir must be owner-only 0o700");
        }
        let source_binary = work_dir.0.join("new_bin");
        let destination_binary = work_dir.0.join("active_bin");
        fs::write(&source_binary, b"new-binary-payload").expect("write src");
        fs::write(&destination_binary, b"old-binary-payload").expect("write dst");
        atomic_replace_binary(&source_binary, &destination_binary).expect("atomic replace");
        assert_eq!(
            fs::read(&destination_binary).expect("read dst"),
            b"new-binary-payload"
        );
    }
}

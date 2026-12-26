//! Self-update command (`frameassembly update`) for the FrameAssembly CLI binary.
//!
//! Checks the newest stable release via GitHub `/releases/latest` redirects using `curl` (or
//! `curl.exe` on Windows). When running from `${CARGO_HOME:-~/.cargo}/bin`, updates via
//! `cargo install frameassembly --locked --force --version <latest>`; otherwise downloads the
//! platform release archive and `SHA256SUMS.txt` into a CSPRNG-named `0o700` temp directory,
//! verifies SHA-256 fail-closed with `sha2::Sha256`, and atomically swaps the executable.

use miette::{IntoDiagnostic, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::{self, Write as _};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Current compiled crate version.
const CURRENT_VERSION_STR: &str = env!("CARGO_PKG_VERSION");

/// Platform-native executable filename.
const BIN_NAME: &str = if cfg!(windows) {
    "frameassembly.exe"
} else {
    "frameassembly"
};

/// GitHub latest-release redirect endpoint (avoids REST API rate limits).
const RELEASES_LATEST_URL: &str = "https://github.com/SteveWinschel/FrameAssembly/releases/latest";

/// Base URL for pinned GitHub Release archive downloads.
const RELEASES_DOWNLOAD_BASE: &str =
    "https://github.com/SteveWinschel/FrameAssembly/releases/download";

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
    /// Parses strict `X.Y.Z` syntax (rejecting pre-release and build suffixes).
    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('.');
        let (major_str, minor_str, patch_str) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let parse_part = |segment: &str| {
            (!segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| segment.parse().ok())?
        };
        Some(Self {
            major: parse_part(major_str)?,
            minor: parse_part(minor_str)?,
            patch: parse_part(patch_str)?,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// RAII temporary working directory named with 128-bit OS CSPRNG entropy and removed on drop.
struct TempWorkDir(
    /// Temporary directory path removed recursively on drop.
    PathBuf,
);

impl TempWorkDir {
    /// Creates an exclusive `0o700` (on Unix) isolated directory under `std::env::temp_dir()`.
    fn new(prefix: &str) -> Result<Self> {
        let base_dir = std::env::temp_dir();
        for _ in 0..16 {
            let random_bytes = crate::generate_os_random_key()?;
            let mut suffix = String::with_capacity(32);
            for byte in random_bytes.iter().take(16) {
                let _ = write!(suffix, "{byte:02x}");
            }
            let directory = base_dir.join(format!("frameassembly_{prefix}_{suffix}"));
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
    let current_exe = std::env::current_exe().into_diagnostic()?;
    if is_inside_cargo_bin(&current_exe) {
        return update_via_cargo(latest);
    }
    update_via_prebuilt_release(latest, &current_exe)
}

/// Resolves the newest stable version from GitHub's `/releases/latest` redirect header.
fn check_latest_version() -> Result<SemVer> {
    let curl = curl_executable();
    let output = Command::new(curl)
        .args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "15",
            "--max-time",
            "30",
            "-fsSLI",
            "-o",
            null_device(),
            "-w",
            "%{url_effective}",
            RELEASES_LATEST_URL,
        ])
        .output()
        .map_err(|io_error| miette::miette!("Failed to run curl to check releases: {io_error}"))?;
    if !output.status.success() {
        return Err(miette::miette!(
            "Failed to check GitHub releases: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let effective_url = String::from_utf8_lossy(&output.stdout);
    parse_version_from_release_url(&effective_url).ok_or_else(|| {
        miette::miette!(
            "Unable to parse release version from redirect URL '{}'",
            effective_url.trim()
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

/// Returns the OS-appropriate `curl` binary name.
const fn curl_executable() -> &'static str {
    if cfg!(windows) { "curl.exe" } else { "curl" }
}

/// Returns the OS null sink path for discarding curl response bodies.
const fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// Returns the expected GitHub Release archive name for `(os_name, arch_name)`.
fn release_archive_name_for(os_name: &str, arch_name: &str) -> Option<&'static str> {
    match (os_name, arch_name) {
        ("linux", "x86_64") => Some("frameassembly-linux-x64.tar.gz"),
        ("linux", "aarch64") => Some("frameassembly-linux-arm64.tar.gz"),
        ("macos", "x86_64") => Some("frameassembly-macos-x64.tar.gz"),
        ("macos", "aarch64") => Some("frameassembly-macos-arm64.tar.gz"),
        ("windows", "x86_64") => Some("frameassembly-windows-x64.zip"),
        ("windows", "aarch64") => Some("frameassembly-windows-arm64.zip"),
        _ => None,
    }
}

/// Resolves `${CARGO_HOME:-~/.cargo}/bin` from explicit environment values.
fn resolve_cargo_bin_from(cargo_home: Option<&OsStr>, home_dir: Option<&Path>) -> Option<PathBuf> {
    let base = match cargo_home {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => home_dir?.join(".cargo"),
    };
    Some(base.join("bin"))
}

/// Returns `true` when `exe_path` resides inside `${CARGO_HOME:-~/.cargo}/bin`.
fn is_inside_cargo_bin(exe_path: &Path) -> bool {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let Some(cargo_bin) =
        resolve_cargo_bin_from(std::env::var_os("CARGO_HOME").as_deref(), home.as_deref())
    else {
        return false;
    };
    let Some(parent) = exe_path.parent() else {
        return false;
    };
    if parent == cargo_bin {
        return true;
    }
    matches!(
        (fs::canonicalize(parent), fs::canonicalize(&cargo_bin)),
        (Ok(left), Ok(right)) if left == right
    )
}

/// Updates an existing Cargo-managed installation using `cargo install --locked --force`.
fn update_via_cargo(latest: SemVer) -> Result<()> {
    println!(
        "Updating via Cargo (cargo install frameassembly --locked --force --version {latest})..."
    );
    let status = Command::new("cargo")
        .args([
            "install",
            "frameassembly",
            "--locked",
            "--force",
            "--version",
            &latest.to_string(),
        ])
        .status()
        .map_err(|io_error| miette::miette!("Failed to run cargo install: {io_error}"))?;
    if !status.success() {
        return Err(miette::miette!("cargo install exited with {status}"));
    }
    println!("Successfully updated frameassembly to v{latest} via Cargo.");
    Ok(())
}

/// Downloads `url` over HTTPS/TLS 1.2+ to `dest` via `curl` / `curl.exe`.
fn download_file(url: &str, dest: &Path) -> Result<()> {
    let output = Command::new(curl_executable())
        .args([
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
        ])
        .output()
        .map_err(|io_error| miette::miette!("Failed to run curl for '{url}': {io_error}"))?;
    if !output.status.success() {
        return Err(miette::miette!(
            "Failed to download '{url}': {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Extracts the expected lowercase 64-hex SHA-256 entry for `archive_name` from `SHA256SUMS.txt`.
fn parse_sha256_sums(contents: &str, archive_name: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        let mut fields = line.split_whitespace();
        let (hash, raw_path) = (fields.next()?, fields.next()?);
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let cleaned = raw_path.trim_start_matches(['*', '.', '/', '\\']);
        let file_name = cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned);
        if file_name == archive_name {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Verifies `file_path` fail-closed against the matching `SHA256SUMS.txt` digest via `sha2::Sha256`.
fn verify_file_sha256(file_path: &Path, archive_name: &str, sums_contents: &str) -> Result<()> {
    let expected = parse_sha256_sums(sums_contents, archive_name).ok_or_else(|| {
        miette::miette!("No SHA-256 entry found for '{archive_name}' in SHA256SUMS.txt")
    })?;
    let mut file = File::open(file_path).into_diagnostic()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer).into_diagnostic()?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let mut actual = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(actual, "{byte:02x}");
    }
    if actual != expected {
        return Err(miette::miette!(
            "SHA-256 verification failed for '{archive_name}' (expected {expected}, got {actual})"
        ));
    }
    Ok(())
}

/// Extracts `.tar.gz` (Unix) or `.zip` (Windows `tar.exe`) into `dest_dir`.
fn extract_archive(archive: &Path, dest_dir: &Path) -> Result<()> {
    let tar_exe = if cfg!(windows) { "tar.exe" } else { "tar" };
    let flag = if cfg!(windows) { "-xf" } else { "-xzf" };
    let output = Command::new(tar_exe)
        .arg(flag)
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .map_err(|io_error| miette::miette!("Failed to run {tar_exe}: {io_error}"))?;
    if !output.status.success() {
        return Err(miette::miette!(
            "Failed to extract {}: {}",
            archive.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Recursively locates `target_name` under `dir`.
fn find_file_recursive(dir: &Path, target_name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_file() && entry.file_name() == target_name {
            return Some(path);
        }
        if path.is_dir()
            && let Some(found) = find_file_recursive(&path, target_name)
        {
            return Some(found);
        }
    }
    None
}

/// Atomically replaces `destination` with `source` using a same-directory CSPRNG staging file.
fn atomic_replace_binary(source: &Path, destination: &Path) -> Result<()> {
    let parent_dir = destination
        .parent()
        .ok_or_else(|| miette::miette!("Destination binary has no parent directory"))?;
    let rand_bytes = crate::generate_os_random_key()?;
    let mut suffix = String::with_capacity(16);
    for byte in rand_bytes.iter().take(8) {
        let _ = write!(suffix, "{byte:02x}");
    }
    let staged_path = parent_dir.join(format!(".{BIN_NAME}.update.{suffix}.tmp"));
    let mut src_file = File::open(source).into_diagnostic()?;
    let mut dst_file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o755);
        }
        options.open(&staged_path).into_diagnostic()?
    };
    if let Err(copy_error) =
        io::copy(&mut src_file, &mut dst_file).and_then(|_| dst_file.sync_all())
    {
        let _ = fs::remove_file(&staged_path);
        return Err(copy_error).into_diagnostic();
    }
    drop(dst_file);

    #[cfg(windows)]
    {
        let backup = parent_dir.join("frameassembly.exe.old");
        let _ = fs::remove_file(&backup);
        if destination.exists() {
            fs::rename(destination, &backup).into_diagnostic()?;
        }
        if let Err(rename_error) = fs::rename(&staged_path, destination) {
            if backup.exists() {
                let _ = fs::rename(&backup, destination);
            }
            let _ = fs::remove_file(&staged_path);
            return Err(rename_error).into_diagnostic();
        }
    }
    #[cfg(not(windows))]
    if let Err(rename_error) = fs::rename(&staged_path, destination) {
        let _ = fs::remove_file(&staged_path);
        return Err(rename_error).into_diagnostic();
    }
    Ok(())
}

/// Downloads, SHA-256 verifies, extracts, and atomically installs a prebuilt GitHub Release binary.
fn update_via_prebuilt_release(latest: SemVer, target_exe: &Path) -> Result<()> {
    let archive_name = release_archive_name_for(std::env::consts::OS, std::env::consts::ARCH)
        .ok_or_else(|| {
            miette::miette!(
                "No prebuilt release archive for {}/{}; update via 'cargo install frameassembly --locked --force'",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
    let base_url = format!("{RELEASES_DOWNLOAD_BASE}/v{latest}");
    let work_dir = TempWorkDir::new("update")?;
    let sums_path = work_dir.0.join("SHA256SUMS.txt");
    let archive_path = work_dir.0.join(archive_name);
    let extract_dir = work_dir.0.join("extract");
    fs::create_dir_all(&extract_dir).into_diagnostic()?;

    download_file(&format!("{base_url}/SHA256SUMS.txt"), &sums_path)?;
    download_file(&format!("{base_url}/{archive_name}"), &archive_path)?;
    let sums_contents = fs::read_to_string(&sums_path).into_diagnostic()?;
    verify_file_sha256(&archive_path, archive_name, &sums_contents)?;
    println!("Verified SHA-256 checksum for {archive_name}.");

    extract_archive(&archive_path, &extract_dir)?;
    let extracted_bin = find_file_recursive(&extract_dir, BIN_NAME).ok_or_else(|| {
        miette::miette!("'{BIN_NAME}' was not found inside downloaded archive '{archive_name}'")
    })?;
    atomic_replace_binary(&extracted_bin, target_exe)?;
    println!("Successfully updated frameassembly to v{latest}.");
    Ok(())
}

/// Unit tests for `SemVer`, release redirect URL parsing, SHA-256 verification, and atomic swap.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Verifies strict `SemVer` parsing, ordering, and prerelease rejection (`3.2.1`, `3.4.0-rc.1`).
    #[test]
    fn test_semver_parse_and_ordering() {
        assert!(SemVer::parse("3.1.2") < SemVer::parse("3.2.1"));
        assert!(SemVer::parse("3.2.1") < SemVer::parse("3.10.0"));
        assert_eq!(SemVer::parse("3.2.1").unwrap().to_string(), "3.2.1");
        for bad in ["v3.2.1", "3.4.0-rc.1", "3.2", "3.2.0.1", ""] {
            assert!(SemVer::parse(bad).is_none());
        }
    }

    /// Verifies `/releases/tag/vX.Y.Z` URL extraction.
    #[test]
    fn test_parse_version_from_release_url() {
        let base = "https://github.com/SteveWinschel/FrameAssembly/releases";
        assert_eq!(
            parse_version_from_release_url(&format!("{base}/tag/v3.2.1")),
            SemVer::parse("3.2.1")
        );
        assert_eq!(
            parse_version_from_release_url(&format!("{base}/tag/v3.4.0-rc.1")),
            None
        );
        assert_eq!(
            parse_version_from_release_url(&format!("{base}/latest")),
            None
        );
    }

    /// Verifies `SHA256SUMS.txt` matching, fail-closed verification, `0o700` CSPRNG `TempWorkDir`,
    /// and atomic executable swap.
    #[test]
    fn test_sha256_temp_dir_and_atomic_replace() {
        let work_dir = TempWorkDir::new("sha_test").expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&work_dir.0)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        let archive_name = "frameassembly-linux-x64.tar.gz";
        let archive_path = work_dir.0.join(archive_name);
        let data = b"frameassembly release payload";
        fs::write(&archive_path, data).expect("write payload");
        let mut expected = String::with_capacity(64);
        for byte in Sha256::digest(data) {
            let _ = write!(expected, "{byte:02x}");
        }
        let sums = format!(
            "{}  other.tar.gz\n{}  ./{archive_name}\n",
            "0".repeat(64),
            expected.to_ascii_uppercase()
        );
        assert!(verify_file_sha256(&archive_path, archive_name, &sums).is_ok());
        assert!(
            verify_file_sha256(
                &archive_path,
                archive_name,
                &format!("{}  {archive_name}\n", "f".repeat(64))
            )
            .is_err()
        );
        assert!(verify_file_sha256(&archive_path, "missing.tar.gz", &sums).is_err());

        let dst = work_dir.0.join("active_bin");
        fs::write(&dst, b"old").expect("write old");
        atomic_replace_binary(&archive_path, &dst).expect("atomic swap");
        assert_eq!(fs::read(&dst).expect("read new"), data);
    }

    /// Verifies `CARGO_HOME/bin` resolution and archive mapping across supported platforms.
    #[test]
    fn test_cargo_bin_and_archive_names() {
        let home = Path::new("/home/alice");
        assert_eq!(
            resolve_cargo_bin_from(Some(OsStr::new("/opt/cargo")), Some(home)),
            Some(PathBuf::from("/opt/cargo/bin"))
        );
        assert_eq!(
            resolve_cargo_bin_from(None, Some(home)),
            Some(PathBuf::from("/home/alice/.cargo/bin"))
        );
        assert_eq!(
            release_archive_name_for("linux", "x86_64"),
            Some("frameassembly-linux-x64.tar.gz")
        );
        assert_eq!(
            release_archive_name_for("windows", "aarch64"),
            Some("frameassembly-windows-arm64.zip")
        );
        assert_eq!(release_archive_name_for("freebsd", "x86_64"), None);
    }
}

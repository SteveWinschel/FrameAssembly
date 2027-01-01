//! Command-line entry point for the FrameAssembly network packet compiler.
//!
//! Compiling `.frasm` code to `.pcap` / `.pcapng` is the default root command, paired with four
//! action subcommands (`new`, `show`, `reverse`, `update`) and built-in `clap` `-h`/`--help` and
//! `-V`/`--version` flags:
//! - `frameassembly <INPUT[.frasm]> [OUTPUT[.pcap]] [-o|--output <FILE>]`
//! - `frameassembly new <FILE[.frasm]>`
//! - `frameassembly show <INPUT[.frasm|.pcap|.pcapng]>`
//! - `frameassembly reverse [-c|--confidential] [--key <FILE>|--save-key <FILE>] <INPUT[.pcap|.pcapng]> [OUTPUT[.frasm]] [-o|--output <FILE>]`
//! - `frameassembly update`

mod updater;

use clap::builder::PathBufValueParser;
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, ArgAction, Command, ValueHint};
use frameassembly::backend::{
    CompileOptions, CompiledFrame, FrameSink, stream_program_to_capture_file,
    stream_program_with_sink,
};
use frameassembly::error::CompilerWarning;
use frameassembly::inspect::{
    format_show_row_with_linktype, stream_show_capture_file, write_packet_ladder_header,
};
use frameassembly::linker::{load_native_project, load_native_project_with_mode};
use frameassembly::parser::CompileLimits;
use frameassembly::reverse::confidential::{
    ConfidentialInventory, ConfidentialKeyMode, ConfidentialOptions,
};
use frameassembly::reverse::{
    stream_reverse_capture_file, stream_reverse_capture_file_confidential,
};
use miette::{IntoDiagnostic, Result};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Maximum keyfile byte size accepted by `reverse -c --key` (`4 KiB`).
const MAX_KEYFILE_BYTES: u64 = 4096;

/// Starter `.frasm` template written by `frameassembly new <FILE>`.
const NEW_FILE_TEMPLATE: &str = "\
// Documentation: https://frameassembly-lang.dev/learn

config {
    mtu 1500

    defaults {
        wait 10ms
        ttl 64
        srcport 49152
        win 64240
        ipid 0
    }
}

capture {
}
";

/// Flag instructing Windows `BCryptGenRandom` to use the system-preferred CSPRNG.
#[cfg(windows)]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

/// Terminal color palette used by `clap` help and usage diagnostics.
const CLI_STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default())
    .error(AnsiColor::Red.on_default().effects(Effects::BOLD))
    .valid(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .invalid(AnsiColor::Yellow.on_default().effects(Effects::BOLD))
    .context(AnsiColor::BrightBlack.on_default())
    .context_value(AnsiColor::Cyan.on_default());

/// Returns `true` when `bytes` begins with a recognized `PCAP` or `PCAPNG` 4-byte file magic.
fn is_capture_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(0..4),
        Some(
            [0x0A, 0x0D, 0x0D, 0x0A]
                | [0xA1, 0xB2, 0xC3, 0xD4]
                | [0xD4, 0xC3, 0xB2, 0xA1]
                | [0xA1, 0xB2, 0x3C, 0x4D]
                | [0x4D, 0x3C, 0xB2, 0xA1]
        )
    )
}

/// Reads up to the first 4 bytes of `path` to sniff capture magic without buffering the whole file.
fn peek_file_magic(path: &Path) -> Result<[u8; 4]> {
    let mut file = File::open(path).into_diagnostic()?;
    let mut buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..]).into_diagnostic()?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(buf)
}

/// Returns `true` when `path` has a `.pcap` or `.pcapng` extension (case-insensitive).
fn is_capture_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pcap") || ext.eq_ignore_ascii_case("pcapng"))
}

/// Returns `true` when `path` has a `.frasm` extension (case-insensitive).
fn is_frasm_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("frasm"))
}

/// Returns `true` when `path` refers to the OS null sink device (`/dev/null` or Windows `NUL`).
fn is_null_device(path: &Path) -> bool {
    path == Path::new("/dev/null")
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| cfg!(windows) && name.eq_ignore_ascii_case("NUL"))
}

/// Returns `true` when `path`'s final extension matches any entry in `exts` (case-insensitive),
/// preserving dotted stems such as `tls1.3` or `node_10.0.0.1`.
fn has_known_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            exts.iter()
                .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        })
}

/// Appends `.<ext>` to `path` without replacing any existing dot-separated stem suffix.
fn append_extension(path: &Path, ext: &str) -> PathBuf {
    let mut path_os = path.as_os_str().to_os_string();
    path_os.push(".");
    path_os.push(ext);
    PathBuf::from(path_os)
}

/// Resolves `frameassembly new <FILE>`, appending `.frasm` unless already `.frasm` and rejecting
/// `.pcap` / `.pcapng` capture extensions.
fn resolve_new_path(path: &Path) -> Result<PathBuf> {
    if is_capture_extension(path) {
        return Err(miette::miette!(
            "Refusing to create a .frasm template at capture path '{}'; specify a '.frasm' path instead",
            sanitize_terminal_text(&path.display().to_string())
        ));
    }
    if is_frasm_extension(path) {
        Ok(path.to_path_buf())
    } else {
        Ok(append_extension(path, "frasm"))
    }
}

/// Resolves a root compile `<INPUT>` path, appending `.frasm` only when no exact non-directory
/// file exists and the path does not already carry a `.frasm`, `.pcap`, or `.pcapng` extension.
fn resolve_compile_input(path: &Path) -> PathBuf {
    if is_capture_extension(path) || (path.exists() && !path.is_dir()) {
        return path.to_path_buf();
    }
    if !has_known_ext(path, &["frasm", "pcap", "pcapng"]) {
        let candidate = append_extension(path, "frasm");
        if candidate.exists() && !candidate.is_dir() {
            return candidate;
        }
    }
    path.to_path_buf()
}

/// Resolves a root compile `<OUTPUT>` path, appending `.pcap` unless already `.pcap`/`.pcapng`/`.frasm`
/// or the OS null sink device.
fn resolve_compile_output(path: &Path) -> PathBuf {
    if is_null_device(path) || has_known_ext(path, &["frasm", "pcap", "pcapng"]) {
        path.to_path_buf()
    } else {
        append_extension(path, "pcap")
    }
}

/// Resolves a `reverse <INPUT>` path, probing `<INPUT>.pcap` and `<INPUT>.pcapng` when no exact
/// file exists and failing closed if both exist.
fn resolve_reverse_input(path: &Path) -> Result<PathBuf> {
    if is_capture_extension(path) || (path.exists() && !path.is_dir()) {
        return Ok(path.to_path_buf());
    }
    if !has_known_ext(path, &["pcap", "pcapng"]) {
        let matches: Vec<PathBuf> = ["pcap", "pcapng"]
            .into_iter()
            .map(|ext| append_extension(path, ext))
            .filter(|candidate| candidate.exists() && !candidate.is_dir())
            .collect();
        match matches.len() {
            0 => return Ok(path.to_path_buf()),
            1 => {
                if let Some(only) = matches.into_iter().next() {
                    return Ok(only);
                }
            }
            _ => {
                let listed = matches
                    .iter()
                    .map(|p| sanitize_terminal_text(&p.display().to_string()))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(miette::miette!(
                    "Ambiguous capture input '{}': multiple matching files exist ({listed}). Specify the full filename with its extension.",
                    sanitize_terminal_text(&path.display().to_string())
                ));
            }
        }
    }
    Ok(path.to_path_buf())
}

/// Resolves a `reverse <OUTPUT>` path, appending `.frasm` unless already `.frasm`/`.pcap`/`.pcapng`
/// or the OS null sink device.
fn resolve_reverse_output(path: &Path) -> PathBuf {
    if is_null_device(path) || has_known_ext(path, &["frasm", "pcap", "pcapng"]) {
        path.to_path_buf()
    } else {
        append_extension(path, "frasm")
    }
}

/// Resolves a `show <INPUT>` path, probing `.frasm`, `.pcap`, and `.pcapng` when no exact file
/// exists and failing closed listing all candidates when 2 or more match.
fn resolve_show_input(path: &Path) -> Result<PathBuf> {
    if path.exists() && !path.is_dir() {
        return Ok(path.to_path_buf());
    }
    if !has_known_ext(path, &["frasm", "pcap", "pcapng"]) {
        let matches: Vec<PathBuf> = ["frasm", "pcap", "pcapng"]
            .into_iter()
            .map(|ext| append_extension(path, ext))
            .filter(|candidate| candidate.exists() && !candidate.is_dir())
            .collect();
        match matches.len() {
            0 => return Ok(path.to_path_buf()),
            1 => {
                if let Some(only) = matches.into_iter().next() {
                    return Ok(only);
                }
            }
            _ => {
                let listed = matches
                    .iter()
                    .map(|p| sanitize_terminal_text(&p.display().to_string()))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(miette::miette!(
                    "Ambiguous input '{}': multiple matching files exist ({listed}). Specify the full filename with its extension.",
                    sanitize_terminal_text(&path.display().to_string())
                ));
            }
        }
    }
    Ok(path.to_path_buf())
}

/// Strips control characters (preserving `\n` and `\t`) before terminal output.
fn sanitize_terminal_text(text: &str) -> String {
    text.chars()
        .filter(|&ch| ch == '\n' || ch == '\t' || !ch.is_control())
        .collect()
}

/// Reads at most `max_bytes` from `path`, failing closed if the file exceeds the limit.
fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let input_file = File::open(path).into_diagnostic()?;
    let mut buffer = Vec::new();
    input_file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)
        .into_diagnostic()?;
    if (buffer.len() as u64) > max_bytes {
        let safe_label = sanitize_terminal_text(&path.display().to_string());
        return Err(miette::miette!(
            "Input '{safe_label}' exceeds maximum supported size of {max_bytes} bytes"
        ));
    }
    Ok(buffer)
}

/// Parses a `64`-hex Crypto-PAn keyfile, trimming outer whitespace and optional UTF-8 BOM,
/// rejecting internal whitespace, and never echoing secret bytes inside error messages.
fn parse_keyfile_hex(raw_bytes: &[u8]) -> Result<[u8; 32]> {
    let text = core::str::from_utf8(raw_bytes)
        .map_err(|_| miette::miette!("Invalid key file: expected UTF-8 64-character hex key"))?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text).trim();
    if trimmed.len() != 64 {
        return Err(miette::miette!(
            "Invalid key file: expected 64 hexadecimal characters (got {})",
            trimmed.len()
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(miette::miette!(
            "Invalid key file: expected 64 hexadecimal characters with no internal whitespace or prefix"
        ));
    }
    let mut key = [0u8; 32];
    for (slot, pair) in key.iter_mut().zip(trimmed.as_bytes().as_chunks::<2>().0) {
        let pair_str = core::str::from_utf8(pair)
            .map_err(|_| miette::miette!("Invalid key file: expected hexadecimal digits"))?;
        *slot = u8::from_str_radix(pair_str, 16)
            .map_err(|_| miette::miette!("Invalid key file: expected hexadecimal digits"))?;
    }
    Ok(key)
}

/// Formats a 32-byte key as `64` lowercase hexadecimal characters followed by `\n` (`65` bytes).
fn format_keyfile_hex(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(65);
    for &byte_val in key {
        use core::fmt::Write as _;
        let _ = write!(out, "{byte_val:02x}");
    }
    out.push('\n');
    out
}

/// Loads and validates a `64`-hex Crypto-PAn keyfile capped at [`MAX_KEYFILE_BYTES`].
///
/// On Unix, warns on `stderr` if group or world permission bits (`mode & 0o077 != 0`) are set.
fn load_keyfile(path: &Path) -> Result<[u8; 32]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = fs::metadata(path)
            && (meta.permissions().mode() & 0o077) != 0
        {
            let safe_path = sanitize_terminal_text(&path.display().to_string());
            eprintln!(
                "Warning: key file '{safe_path}' is accessible by group or others (recommended permissions: 0600)."
            );
        }
    }
    let raw_bytes = read_bounded_file(path, MAX_KEYFILE_BYTES)?;
    parse_keyfile_hex(&raw_bytes)
}

/// Atomically creates a new keyfile (`mode 0o600` on Unix) containing `64` lowercase hex + `\n`.
fn write_keyfile(path: &Path, key: &[u8; 32]) -> Result<()> {
    let encoded = format_keyfile_hex(key);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| {
        let safe_path = sanitize_terminal_text(&path.display().to_string());
        miette::miette!("Failed to create key file '{safe_path}': {err}")
    })?;
    file.write_all(encoded.as_bytes()).into_diagnostic()?;
    file.flush().into_diagnostic()
}

/// Writes `text` to `stdout`, exiting `0` cleanly when the downstream reader closes (`BrokenPipe`).
fn write_stdout_text(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(io_error) if io_error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(io_error) => Err(io_error).into_diagnostic(),
    }
}

/// Prints compiler warnings and optional help hints to `stderr` without aborting compilation.
fn emit_compiler_warnings(warnings: &[CompilerWarning]) {
    for warning in warnings {
        let safe_msg = sanitize_terminal_text(&warning.message);
        if let Some(ref file) = warning.file {
            let safe_file = sanitize_terminal_text(file);
            eprintln!("Warning ({safe_file}): {safe_msg}");
        } else {
            eprintln!("Warning: {safe_msg}");
        }
        if let Some(ref help) = warning.help {
            let safe_help = sanitize_terminal_text(help);
            eprintln!("  help: {safe_help}");
        }
    }
}

/// Returns `true` when `left` and `right` refer to the same regular file on disk.
fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left_meta), Ok(right_meta)) = (fs::metadata(left), fs::metadata(right)) {
            if !left_meta.file_type().is_file() || !right_meta.file_type().is_file() {
                return false;
            }
            return left_meta.dev() == right_meta.dev() && left_meta.ino() == right_meta.ino();
        }
    }
    if left == right {
        return true;
    }
    matches!(
        (fs::canonicalize(left), fs::canonicalize(right)),
        (Ok(left_canonical), Ok(right_canonical)) if left_canonical == right_canonical
    )
}

/// Derives the default output path by replacing `input`'s extension with `default_ext`, or
/// appending `.default_ext` when `input` already uses that extension to avoid in-place overwrite.
fn derive_default_output_path(input: &Path, default_ext: &str) -> PathBuf {
    let same_ext = input
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(default_ext));
    if !same_ext {
        let candidate = input.with_extension(default_ext);
        if candidate != input {
            return candidate;
        }
    }
    let mut path_os = input.as_os_str().to_os_string();
    path_os.push(".");
    path_os.push(default_ext);
    PathBuf::from(path_os)
}

/// Generates a fresh 32-byte cryptographically secure random key from the OS CSPRNG.
pub(crate) fn generate_os_random_key() -> Result<[u8; 32]> {
    #[cfg(unix)]
    {
        let mut key = [0u8; 32];
        let mut urandom_file = File::open("/dev/urandom").into_diagnostic()?;
        urandom_file.read_exact(&mut key).into_diagnostic()?;
        Ok(key)
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm_handle: *mut std::ffi::c_void,
                buffer: *mut u8,
                buffer_len: u32,
                flags: u32,
            ) -> i32;
        }
        let mut key = [0u8; 32];
        let key_len = u32::try_from(key.len())
            .map_err(|_| miette::miette!("OS CSPRNG key length exceeds u32::MAX"))?;
        // SAFETY: Passing a null handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` directs
        // Windows CNG to fill the valid mutable stack buffer `key` with `key_len` random bytes.
        let nt_status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                key.as_mut_ptr(),
                key_len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if nt_status != 0 {
            return Err(miette::miette!(
                "OS CSPRNG (BCryptGenRandom) failed with NTSTATUS 0x{nt_status:08X}"
            ));
        }
        Ok(key)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(miette::miette!(
            "No supported OS CSPRNG available on this platform."
        ))
    }
}

/// Generates a fresh `u64` seed from the OS CSPRNG for unseeded `.frasm` compilations.
fn generate_os_random_seed() -> Result<u64> {
    let key = generate_os_random_key()?;
    let bytes: [u8; 8] = core::array::from_fn(|i| key[i]);
    Ok(u64::from_le_bytes(bytes))
}

/// Prompts a single `[Y/n]` question when `item_count > 0`, defaulting empty replies to `true`.
fn prompt_yes_no_category<R: io::BufRead, W: io::Write>(
    item_count: usize,
    question: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<bool> {
    if item_count == 0 {
        return Ok(false);
    }
    let safe_question = sanitize_terminal_text(question);
    let mut response_line = String::new();
    loop {
        write!(writer, "{safe_question} [Y/n] ").into_diagnostic()?;
        writer.flush().into_diagnostic()?;
        response_line.clear();
        if reader.read_line(&mut response_line).into_diagnostic()? == 0 {
            return Err(miette::miette!(
                "Aborted: end of input while awaiting confirmation."
            ));
        }
        match response_line.trim().to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => {
                writeln!(writer, "Please enter 'y' (yes) or 'n' (no).").into_diagnostic()?;
            }
        }
    }
}

/// Interactively prompts on `writer` for every non-zero confidential category in `inventory`.
fn prompt_confidential_options<R: io::BufRead, W: io::Write>(
    inventory: &ConfidentialInventory,
    key: [u8; 32],
    reader: &mut R,
    writer: &mut W,
) -> Result<ConfidentialOptions> {
    let obfuscate_ips = prompt_yes_no_category(
        inventory.ip_count,
        &format!(
            "Obfuscate {} IP address/subnet occurrence(s) with Crypto-PAn?",
            inventory.ip_count
        ),
        reader,
        writer,
    )?;
    let obfuscate_macs_and_l2 = prompt_yes_no_category(
        inventory.mac_and_l2_count,
        &format!(
            "Obfuscate {} MAC address/L2 discovery field(s)?",
            inventory.mac_and_l2_count
        ),
        reader,
        writer,
    )?;
    let obfuscate_names_and_ids = prompt_yes_no_category(
        inventory.names_and_ids_count,
        &format!(
            "Pseudonymize {} hostname, domain, URI, or subscriber ID field(s)?",
            inventory.names_and_ids_count
        ),
        reader,
        writer,
    )?;
    let redact_credentials = prompt_yes_no_category(
        inventory.credentials_count,
        &format!(
            "Redact {} credential or authentication field(s)?",
            inventory.credentials_count
        ),
        reader,
        writer,
    )?;
    let cut_payloads_and_bodies = prompt_yes_no_category(
        inventory.payloads_and_bodies_count,
        &format!(
            "Cut {} free-text body, comment, or raw payload modifier(s)?",
            inventory.payloads_and_bodies_count
        ),
        reader,
        writer,
    )?;
    Ok(ConfidentialOptions {
        key,
        obfuscate_ips,
        obfuscate_macs_and_l2,
        obfuscate_names_and_ids,
        redact_credentials,
        cut_payloads_and_bodies,
    })
}

/// Streaming [`FrameSink`] emitting packet-ladder rows directly to a buffered writer.
struct ShowLadderSink<W: io::Write> {
    /// Buffered destination writer (`StdoutLock`).
    writer: W,
    /// Timestamp of packet 0 (used to compute relative millisecond deltas).
    base_ts: Option<u64>,
    /// Number of rows written so far.
    count: u64,
    /// Set to `true` once downstream closes stdout (`BrokenPipe`).
    broken_pipe: bool,
}

impl<W: io::Write> ShowLadderSink<W> {
    /// Creates a new streaming packet-ladder sink wrapping `writer`.
    fn new(writer: W) -> Self {
        Self {
            writer,
            base_ts: None,
            count: 0,
            broken_pipe: false,
        }
    }
}

impl<W: io::Write> FrameSink for ShowLadderSink<W> {
    /// Formats and writes one compiled frame row directly to stdout, ignoring `BrokenPipe`.
    fn emit_frame(&mut self, frame: CompiledFrame) -> core::result::Result<(), String> {
        if self.broken_pipe {
            return Ok(());
        }
        let base = *self.base_ts.get_or_insert(frame.timestamp_ns);
        let row = format_show_row_with_linktype(
            self.count as usize,
            frame.timestamp_ns,
            base,
            &frame.data,
            frame.linktype,
            Some(frame.protocol.display_label()),
        );
        match writeln!(self.writer, "{row}") {
            Ok(()) => {
                self.count += 1;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                self.broken_pipe = true;
                Ok(())
            }
            Err(err) => Err(format!("Failed writing packet ladder row: {err}")),
        }
    }
}

/// Constructs the `clap::Command` definition for the `frameassembly` CLI.
fn build_cli() -> Command {
    Command::new("frameassembly")
        .version(env!("CARGO_PKG_VERSION"))
        .propagate_version(true)
        .disable_help_subcommand(true)
        .about("Compile .frasm network traffic code to .pcap/.pcapng and reverse captures back to .frasm")
        .after_help(
            "Examples:\n  frameassembly new demo\n  frameassembly demo\n  frameassembly show demo.frasm\n  frameassembly reverse capture.pcap\n\nDocumentation: https://frameassembly-lang.dev/learn\nFeedback & protocol requests: https://github.com/SteveWinschel/FrameAssembly/issues",
        )
        .styles(CLI_STYLES)
        .subcommand_negates_reqs(true)
        .args_conflicts_with_subcommands(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("input")
                .value_name("INPUT.frasm")
                .help("Path to the input .frasm file")
                .required(true)
                .index(1)
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .arg(
            Arg::new("output")
                .value_name("OUTPUT.pcap")
                .help("Optional output .pcap/.pcapng path (defaults to <input_stem>.pcap)")
                .index(2)
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .arg(
            Arg::new("output_flag")
                .short('o')
                .long("output")
                .value_name("FILE")
                .help("Output .pcap/.pcapng path")
                .conflicts_with("output")
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .subcommand(
            Command::new("new")
                .about("Create a new starter .frasm file from the default template")
                .arg(
                    Arg::new("file")
                        .value_name("FILE")
                        .help("Path to the new .frasm file (appends .frasm if omitted)")
                        .required(true)
                        .index(1)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                ),
        )
        .subcommand(
            Command::new("show")
                .about("Validate a .frasm file or inspect a .pcap/.pcapng capture without writing a file")
                .arg(
                    Arg::new("input")
                        .value_name("INPUT")
                        .help("Path to the input .frasm or .pcap/.pcapng file")
                        .required(true)
                        .index(1)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                ),
        )
        .subcommand(
            Command::new("reverse")
                .about("Reverse a .pcap or .pcapng capture file into .frasm code")
                .arg(
                    Arg::new("input")
                        .value_name("INPUT.pcap")
                        .help("Path to the input .pcap or .pcapng capture file")
                        .required(true)
                        .index(1)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("output")
                        .value_name("OUTPUT.frasm")
                        .help("Optional output .frasm path (defaults to <input_stem>.frasm)")
                        .index(2)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("output_flag")
                        .short('o')
                        .long("output")
                        .value_name("FILE")
                        .help("Output .frasm path")
                        .conflicts_with("output")
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("confidential")
                        .short('c')
                        .long("confidential")
                        .help("Interactively select confidential categories to obfuscate or cut [Y/n]")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("key")
                        .long("key")
                        .value_name("FILE")
                        .help("Load an existing 64-hex Crypto-PAn keyfile (requires -c)")
                        .requires("confidential")
                        .conflicts_with("save_key")
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("save_key")
                        .long("save-key")
                        .value_name("FILE")
                        .help("Save the generated 64-hex Crypto-PAn keyfile with mode 0600 (requires -c)")
                        .requires("confidential")
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                ),
        )
        .subcommand(Command::new("update").about("Update frameassembly to the newest release"))
}

/// Validates keyfile paths against `<INPUT.pcap>`, `<OUTPUT.frasm>`, and capture/source extensions.
fn resolve_key_mode(
    key_path: Option<PathBuf>,
    save_key_path: Option<PathBuf>,
    input_path: &Path,
    out_file: &Path,
) -> Result<(ConfidentialKeyMode, Option<[u8; 32]>)> {
    match (key_path, save_key_path) {
        (Some(path), None) => {
            if paths_refer_to_same_file(&path, out_file) {
                return Err(miette::miette!(
                    "Key file '{}' must be distinct from output '{}'",
                    sanitize_terminal_text(&path.display().to_string()),
                    sanitize_terminal_text(&out_file.display().to_string()),
                ));
            }
            let key = load_keyfile(&path)?;
            Ok((ConfidentialKeyMode::LoadKey(path), Some(key)))
        }
        (None, Some(path)) => {
            if is_capture_extension(&path) || is_frasm_extension(&path) {
                return Err(miette::miette!(
                    "Refusing to write key file to capture or .frasm path '{}'",
                    sanitize_terminal_text(&path.display().to_string()),
                ));
            }
            if paths_refer_to_same_file(&path, input_path)
                || paths_refer_to_same_file(&path, out_file)
            {
                return Err(miette::miette!(
                    "Refusing to overwrite input or output file with '--save-key {}'",
                    sanitize_terminal_text(&path.display().to_string()),
                ));
            }
            if path.exists() {
                return Err(miette::miette!(
                    "Refusing to overwrite existing key file '{}'",
                    sanitize_terminal_text(&path.display().to_string()),
                ));
            }
            Ok((ConfidentialKeyMode::SaveKey(path), None))
        }
        (None, None) => Ok((ConfidentialKeyMode::Ephemeral, None)),
        (Some(_), Some(_)) => Err(miette::miette!(
            "Flags '--key' and '--save-key' cannot be used together"
        )),
    }
}

/// Writes the default starter `.frasm` template to `target_path` without overwriting existing files.
fn create_new_frasm_file(raw_path: &Path) -> Result<PathBuf> {
    let target_path = resolve_new_path(raw_path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target_path)
        .map_err(|err| {
            let safe_path = sanitize_terminal_text(&target_path.display().to_string());
            if err.kind() == io::ErrorKind::AlreadyExists {
                miette::miette!("Refusing to overwrite existing file '{safe_path}'")
            } else {
                miette::miette!("Failed to create '{safe_path}': {err}")
            }
        })?;
    file.write_all(NEW_FILE_TEMPLATE.as_bytes())
        .into_diagnostic()?;
    file.flush().into_diagnostic()?;
    Ok(target_path)
}

/// Runs the `frameassembly new` subcommand.
fn run_new(subcommand_matches: &mut clap::ArgMatches) -> Result<()> {
    let raw_path = subcommand_matches
        .remove_one::<PathBuf>("file")
        .ok_or_else(|| miette::miette!("Missing destination .frasm file path"))?;
    let created_path = create_new_frasm_file(&raw_path)?;
    write_stdout_text(&format!(
        "Created {}\n",
        sanitize_terminal_text(&created_path.display().to_string())
    ))
}

/// Runs the `frameassembly reverse` subcommand using unlimited 2-pass streaming.
fn run_reverse(subcommand_matches: &mut clap::ArgMatches) -> Result<()> {
    let raw_input_path = subcommand_matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .pcap / .pcapng file"))?;
    let input_path = resolve_reverse_input(&raw_input_path)?;
    let flag_output = subcommand_matches.remove_one::<PathBuf>("output_flag");
    let positional_output = subcommand_matches.remove_one::<PathBuf>("output");
    let out_file = flag_output
        .or(positional_output)
        .map(|p| resolve_reverse_output(&p))
        .unwrap_or_else(|| derive_default_output_path(&input_path, "frasm"));
    let confidential_mode = subcommand_matches.get_flag("confidential");
    let key_path = subcommand_matches.remove_one::<PathBuf>("key");
    let save_key_path = subcommand_matches.remove_one::<PathBuf>("save_key");

    if is_capture_extension(&out_file) {
        return Err(miette::miette!(
            "Refusing to write .frasm source code to capture path '{}'; specify a '.frasm' output path instead",
            sanitize_terminal_text(&out_file.display().to_string())
        ));
    }
    if paths_refer_to_same_file(&input_path, &out_file) {
        return Err(miette::miette!(
            "Refusing to overwrite input capture '{}' in place; specify a distinct '.frasm' output path",
            sanitize_terminal_text(&input_path.display().to_string())
        ));
    }
    if confidential_mode && (!io::stdin().is_terminal() || !io::stderr().is_terminal()) {
        return Err(miette::miette!(
            "Flag '-c'/'--confidential' requires an interactive terminal (TTY) on stdin and stderr for confirmation prompts."
        ));
    }

    let reverse_output = if confidential_mode {
        let (key_mode, preloaded_key) =
            resolve_key_mode(key_path, save_key_path, &input_path, &out_file)?;
        stream_reverse_capture_file_confidential(&input_path, &out_file, |inventory| {
            let key = match preloaded_key {
                Some(loaded) => loaded,
                None => generate_os_random_key().map_err(|err| err.to_string())?,
            };
            let options = if !inventory.has_any() {
                eprintln!(
                    "Note: 0 confidential address, identity, credential, or payload items detected."
                );
                ConfidentialOptions {
                    key,
                    obfuscate_ips: false,
                    obfuscate_macs_and_l2: false,
                    obfuscate_names_and_ids: false,
                    redact_credentials: false,
                    cut_payloads_and_bodies: false,
                }
            } else {
                let mut stdin_reader = io::stdin().lock();
                let mut stderr_writer = io::stderr().lock();
                prompt_confidential_options(inventory, key, &mut stdin_reader, &mut stderr_writer)
                    .map_err(|err| err.to_string())?
            };
            // Save keyfile AFTER prompt completion, even when 0 confidential items were detected.
            if let ConfidentialKeyMode::SaveKey(ref save_path) = key_mode {
                write_keyfile(save_path, &options.key).map_err(|err| err.to_string())?;
            }
            Ok(options)
        })
        .map_err(|reverse_error| miette::miette!("reverse error: {reverse_error}"))?
    } else {
        stream_reverse_capture_file(&input_path, &out_file)
            .map_err(|reverse_error| miette::miette!("reverse error: {reverse_error}"))?
    };

    for warning in &reverse_output.warnings {
        eprintln!("Warning: {}", sanitize_terminal_text(warning));
    }

    write_stdout_text(&format!(
        "Wrote {} ({} host(s), {} packet(s) reversed from {})\n",
        sanitize_terminal_text(&out_file.display().to_string()),
        reverse_output.host_count,
        reverse_output.packet_count,
        sanitize_terminal_text(&input_path.display().to_string()),
    ))
}

/// Runs the `frameassembly show` subcommand using unlimited streaming with clean `BrokenPipe` exit.
fn run_show(subcommand_matches: &mut clap::ArgMatches) -> Result<()> {
    let raw_file_path = subcommand_matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .frasm or capture file"))?;
    let file_path = resolve_show_input(&raw_file_path)?;
    let magic = peek_file_magic(&file_path)?;
    if is_capture_extension(&file_path) || is_capture_magic(&magic) {
        let stdout = io::stdout();
        let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
        let (packet_count, warnings) = stream_show_capture_file(&file_path, &mut writer)
            .map_err(|show_error| miette::miette!("show error: {show_error}"))?;
        drop(writer);
        for warning in &warnings {
            eprintln!("Warning: {}", sanitize_terminal_text(warning));
        }
        if packet_count == 0 {
            eprintln!("Warning: capture contains 0 frames.");
        }
        return Ok(());
    }

    let project = load_native_project_with_mode(&file_path, true, CompileLimits::UNLIMITED)?;
    let seed_override = generate_os_random_seed()?;
    project.with_program(|program| {
        emit_compiler_warnings(&program.warnings);
        if program.is_library {
            let safe_input = sanitize_terminal_text(&file_path.display().to_string());
            return write_stdout_text(&format!(
                "Validated library {safe_input} ({} host(s), {} flow(s))\n",
                program.hosts.len(),
                program.flows.len(),
            ));
        }
        let stdout = io::stdout();
        let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
        if let Err(err) = write_packet_ladder_header(&mut writer) {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err).into_diagnostic();
        }
        let mut sink = ShowLadderSink::new(writer);
        let options = CompileOptions {
            seed_override: program.config.random_seed.is_none().then_some(seed_override),
            limits: CompileLimits::UNLIMITED,
        };
        let (stats, _hosts) = stream_program_with_sink(program, options, &mut sink)
            .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
        if !sink.broken_pipe
            && let Err(err) = sink.writer.flush()
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(err).into_diagnostic();
        }
        if stats.packet_count == 0 && !sink.broken_pipe {
            eprintln!(
                "Warning: 0 packets emitted — check that 'capture {{ ... }}' invokes a flow or packet statement."
            );
        }
        Ok(())
    })?
}

/// Runs the default root compile command (`frameassembly <INPUT.frasm> [OUTPUT.pcap] [-o <FILE>]`).
fn run_compile(matches: &mut clap::ArgMatches) -> Result<()> {
    let raw_file_path = matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .frasm file"))?;
    let file_path = resolve_compile_input(&raw_file_path);
    let flag_output = matches.remove_one::<PathBuf>("output_flag");
    let positional_output = matches.remove_one::<PathBuf>("output");
    let output_pcap = flag_output
        .or(positional_output)
        .map(|p| resolve_compile_output(&p))
        .unwrap_or_else(|| derive_default_output_path(&file_path, "pcap"));

    if is_capture_extension(&file_path) {
        let safe_input = sanitize_terminal_text(&file_path.display().to_string());
        return Err(miette::miette!(
            "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse {safe_input}"
        ));
    }
    if is_frasm_extension(&output_pcap) {
        let safe_input = sanitize_terminal_text(&file_path.display().to_string());
        let safe_output = sanitize_terminal_text(&output_pcap.display().to_string());
        return Err(miette::miette!(
            "Refusing to write binary PCAP output to source file '{safe_output}'; specify a '.pcap' or '.pcapng' output path instead:\n  frameassembly {safe_input} [out.pcap]"
        ));
    }
    if paths_refer_to_same_file(&file_path, &output_pcap) {
        let safe_input = sanitize_terminal_text(&file_path.display().to_string());
        return Err(miette::miette!(
            "Refusing to overwrite input file '{safe_input}' in place; specify a distinct '.pcap' or '.pcapng' output path"
        ));
    }

    let magic = peek_file_magic(&file_path)?;
    if is_capture_magic(&magic) {
        let safe_display = sanitize_terminal_text(&file_path.display().to_string());
        return Err(miette::miette!(
            "Direct capture invocation is not supported for binary capture '{safe_display}'; use 'frameassembly reverse {safe_display}' or 'frameassembly show {safe_display}' instead"
        ));
    }

    let is_classic_pcap = output_pcap
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pcap"));
    let format_label = if is_classic_pcap {
        "classic pcap"
    } else {
        "pcapng"
    };

    let project = load_native_project(&file_path, CompileLimits::UNLIMITED)?;
    let os_seed = generate_os_random_seed()?;
    project.with_program(|program| {
        emit_compiler_warnings(&program.warnings);
        let seed_override = program.config.random_seed.is_none().then_some(os_seed);
        let stats =
            stream_program_to_capture_file(program, &output_pcap, is_classic_pcap, seed_override)
                .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
        if stats.packet_count == 0 {
            eprintln!("Warning: 0 packets emitted — capture contains header only.");
        }
        let parsed_banner = if program.flows.is_empty() {
            format!("Successfully parsed {} hosts", program.hosts.len())
        } else {
            format!(
                "Successfully parsed {} hosts, {} flows",
                program.hosts.len(),
                program.flows.len(),
            )
        };
        let safe_output = sanitize_terminal_text(&output_pcap.display().to_string());
        write_stdout_text(&format!(
            "{parsed_banner}\nWrote {safe_output} ({} packet(s), {format_label})\n",
            stats.packet_count
        ))
    })?
}

/// Parses and dispatches `raw_args` through `clap`.
fn run_cli(raw_args: Vec<OsString>) -> Result<()> {
    let mut matches = build_cli().get_matches_from(raw_args);
    match matches.remove_subcommand() {
        Some((name, mut sub_matches)) => match name.as_str() {
            "new" => run_new(&mut sub_matches),
            "show" => run_show(&mut sub_matches),
            "reverse" => run_reverse(&mut sub_matches),
            "update" => updater::run_update(),
            other => Err(miette::miette!("Unknown subcommand '{other}'")),
        },
        None => run_compile(&mut matches),
    }
}

/// Entry point for the `frameassembly` CLI binary.
///
/// # Errors
/// Returns a [`miette::Result`] error if argument validation, file I/O, parsing, compilation,
/// reverse decompilation, or self-update fails.
fn main() -> Result<()> {
    updater::cleanup_stale_windows_old_exe();
    run_cli(std::env::args_os().collect())
}

/// Unit tests for the lean file-based CLI contract, keyfiles, and interactive prompt helpers.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    /// Validates `clap::Command` invariants (no conflicting flags, duplicate indices, or bad defaults).
    #[test]
    fn verify_cli_invariants() {
        build_cli().debug_assert();
    }

    /// Verifies `derive_default_output_path` extension replacement and same-extension safety.
    #[test]
    fn test_derive_default_output_path() {
        assert_eq!(
            derive_default_output_path(Path::new("example.frasm"), "pcap"),
            PathBuf::from("example.pcap")
        );
        assert_eq!(
            derive_default_output_path(Path::new("already.pcap"), "pcap"),
            PathBuf::from("already.pcap.pcap")
        );
        assert_eq!(
            derive_default_output_path(Path::new("traces/cap.pcapng"), "frasm"),
            PathBuf::from("traces/cap.frasm")
        );
        assert_eq!(
            derive_default_output_path(Path::new("already.frasm"), "frasm"),
            PathBuf::from("already.frasm.frasm")
        );
    }

    /// Verifies root compile, the 4 action subcommands (`new`, `show`, `reverse`, `update`), built-in
    /// `-h`/`--help` and `-V`/`--version`, disabled `help`/`version` subcommands,
    /// `conflicts_with("output")`, and `--key`/`--save-key` constraints.
    #[test]
    fn test_cli_structure_and_flags() {
        let command = build_cli();
        assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
        let mut help_cmd = build_cli();
        let help_text = help_cmd.render_help().to_string();
        for expected in [
            "<INPUT.frasm>",
            "[OUTPUT.pcap]",
            "new",
            "show",
            "reverse",
            "update",
            "Documentation: https://frameassembly-lang.dev/learn",
            "-o",
            "--output",
            "-h",
            "--help",
            "-V",
            "--version",
        ] {
            assert!(
                help_text.contains(expected),
                "missing '{expected}' in:\n{help_text}"
            );
        }
        assert!(!help_text.contains("Learn & docs:"));
        assert!(!help_text.contains("stdin") && !help_text.contains("stdout"));

        for flag_args in [
            ["frameassembly", "-V"].as_slice(),
            ["frameassembly", "--version"].as_slice(),
            ["frameassembly", "reverse", "--version"].as_slice(),
            ["frameassembly", "show", "-V"].as_slice(),
        ] {
            let err = build_cli()
                .try_get_matches_from(flag_args.iter().copied())
                .expect_err("version flag exits with DisplayVersion");
            assert_eq!(err.kind(), ErrorKind::DisplayVersion);
        }

        for conflict_argv in [
            ["frameassembly", "demo.frasm", "pos.pcap", "-o", "flag.pcap"].as_slice(),
            [
                "frameassembly",
                "reverse",
                "cap.pcap",
                "pos.frasm",
                "--output=flag.frasm",
            ]
            .as_slice(),
            [
                "frameassembly",
                "reverse",
                "-c",
                "--key",
                "a.key",
                "--save-key",
                "b.key",
                "cap.pcap",
            ]
            .as_slice(),
        ] {
            let err = build_cli()
                .try_get_matches_from(conflict_argv.iter().copied())
                .expect_err("conflicting options must fail");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }

        for req_argv in [
            ["frameassembly", "reverse", "--key", "a.key", "cap.pcap"].as_slice(),
            [
                "frameassembly",
                "reverse",
                "--save-key",
                "a.key",
                "cap.pcap",
            ]
            .as_slice(),
        ] {
            let err = build_cli()
                .try_get_matches_from(req_argv.iter().copied())
                .expect_err("--key and --save-key must require -c");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        }

        assert_eq!(
            build_cli()
                .try_get_matches_from(["frameassembly", "help"])
                .unwrap_or_else(|_| panic!("help parses as positional"))
                .get_one::<PathBuf>("input"),
            Some(&PathBuf::from("help"))
        );
        assert_eq!(
            build_cli()
                .try_get_matches_from(["frameassembly", "version"])
                .unwrap_or_else(|_| panic!("version parses as positional"))
                .get_one::<PathBuf>("input"),
            Some(&PathBuf::from("version"))
        );
    }

    /// Verifies `64`-hex keyfile parsing trims outer whitespace/BOM, rejects internal whitespace,
    /// and never echoes secret bytes in error messages.
    #[test]
    fn test_parse_and_write_keyfile() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let formatted = format_keyfile_hex(&key);
        assert_eq!(formatted.len(), 65);
        assert!(formatted.ends_with('\n'));
        assert_eq!(parse_keyfile_hex(formatted.as_bytes()).unwrap(), key);

        let with_bom_crlf = format!("\u{FEFF}  {}\r\n", formatted.trim().to_ascii_uppercase());
        assert_eq!(parse_keyfile_hex(with_bom_crlf.as_bytes()).unwrap(), key);

        let bad_internal_ws = "00000000000000000000000000000000 0000000000000000000000000000000";
        let err_msg = parse_keyfile_hex(bad_internal_ws.as_bytes())
            .expect_err("internal whitespace rejected")
            .to_string();
        assert!(!err_msg.contains("00000000"));

        let secret_short = "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcde";
        let short_err = parse_keyfile_hex(secret_short.as_bytes())
            .expect_err("63 chars rejected")
            .to_string();
        assert!(!short_err.contains("deadbeef"));

        let temp_path = std::env::temp_dir().join(format!(
            "frasm_test_key_{}_{}.key",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _guard = RemoveOnDrop(temp_path.clone());
        write_keyfile(&temp_path, &key).unwrap();
        assert!(write_keyfile(&temp_path, &key).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&temp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(load_keyfile(&temp_path).unwrap(), key);
    }

    /// Verifies control-character stripping preserves `\n` and `\t` while removing C0/C1 controls.
    #[test]
    fn test_sanitize_terminal_text() {
        assert_eq!(
            sanitize_terminal_text("ok\tline\n\x07\u{009b}bad"),
            "ok\tline\nbad"
        );
    }

    /// Verifies `[Y/n]` prompt parsing defaults empty input to `true` and respects `n`.
    #[test]
    fn test_prompt_yes_no_category() {
        let mut out = Vec::new();
        let mut yes_in = io::Cursor::new(b"\n");
        assert!(prompt_yes_no_category(2, "Redact?", &mut yes_in, &mut out).unwrap());
        let mut no_in = io::Cursor::new(b"n\n");
        assert!(!prompt_yes_no_category(2, "Redact?", &mut no_in, &mut out).unwrap());
        let mut empty_in = io::Cursor::new(b"");
        assert!(!prompt_yes_no_category(0, "Skip?", &mut empty_in, &mut out).unwrap());
    }

    /// Verifies `frameassembly new` template emission, no-overwrite safety, dotted stems,
    /// `/dev/null` bypass, and fail-closed implicit extension disambiguation.
    #[test]
    fn test_new_template_and_implicit_extensions() {
        let dir = std::env::temp_dir().join(format!(
            "frasm_test_ext_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        struct RemoveDirOnDrop(PathBuf);
        impl Drop for RemoveDirOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fs::create_dir_all(&dir).unwrap();
        let _guard = RemoveDirOnDrop(dir.clone());

        let created = create_new_frasm_file(&dir.join("tls1.3")).unwrap();
        assert_eq!(created, dir.join("tls1.3.frasm"));
        let contents = fs::read_to_string(&created).unwrap();
        assert_eq!(contents, NEW_FILE_TEMPLATE);
        assert!(create_new_frasm_file(&dir.join("tls1.3")).is_err());
        assert!(resolve_new_path(&dir.join("bad.pcap")).is_err());
        assert!(resolve_new_path(&dir.join("bad.pcapng")).is_err());

        assert_eq!(
            resolve_compile_input(&dir.join("tls1.3")),
            dir.join("tls1.3.frasm")
        );
        assert_eq!(
            resolve_compile_output(&dir.join("tls1.3")),
            dir.join("tls1.3.pcap")
        );
        assert_eq!(
            resolve_reverse_output(&dir.join("node_10.0.0.1")),
            dir.join("node_10.0.0.1.frasm")
        );
        #[cfg(unix)]
        {
            assert_eq!(
                resolve_compile_output(Path::new("/dev/null")),
                PathBuf::from("/dev/null")
            );
            assert_eq!(
                resolve_reverse_output(Path::new("/dev/null")),
                PathBuf::from("/dev/null")
            );
        }

        // Single-match resolution succeeds for `show` and `reverse`.
        assert_eq!(
            resolve_show_input(&dir.join("tls1.3")).unwrap(),
            dir.join("tls1.3.frasm")
        );
        let cap_v1 = dir.join("trace.pcap");
        let cap_v2 = dir.join("trace.pcapng");
        fs::write(&cap_v1, b"").unwrap();
        assert_eq!(resolve_reverse_input(&dir.join("trace")).unwrap(), cap_v1);
        assert_eq!(resolve_show_input(&dir.join("trace")).unwrap(), cap_v1);

        // Two or more matches fail closed listing all candidates.
        fs::write(&cap_v2, b"").unwrap();
        let rev_err = resolve_reverse_input(&dir.join("trace"))
            .expect_err("ambiguous reverse input must fail closed")
            .to_string();
        assert!(rev_err.contains("trace.pcap") && rev_err.contains("trace.pcapng"));

        fs::write(dir.join("trace.frasm"), b"").unwrap();
        let show_err = resolve_show_input(&dir.join("trace"))
            .expect_err("ambiguous show input must fail closed")
            .to_string();
        assert!(
            show_err.contains("trace.frasm")
                && show_err.contains("trace.pcap")
                && show_err.contains("trace.pcapng")
        );
    }
}

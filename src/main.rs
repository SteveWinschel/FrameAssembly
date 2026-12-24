//! Command-line interface entry point for the FrameAssembly network packet compiler.
//!
//! Compiling `.frasm` network traffic code to `.pcap` / `.pcapng` is the default root command,
//! paired with five subcommands across **1,175 native Layer 2 through Layer 7 protocols**:
//! - `frameassembly <input.frasm|-> [output.pcap|-]` (or `-o`/`--output <FILE>`) validates `.frasm`
//!   code (or `stdin`) and writes a nanosecond-precision `.pcap` / `PCAPNG` capture file (or
//!   streams `PCAPNG` to `stdout`).
//! - `frameassembly show <input.frasm|capture.pcap|capture.pcapng|->` displays a relative-timestamp
//!   packet ladder table to standard output without writing a capture file to disk.
//! - `frameassembly reverse [-c|--confidential] <input.pcap|-> [output.frasm|-]` (or
//!   `-o`/`--output <FILE>`) reverses a `.pcap` or `.pcapng` capture stream into `.frasm` code
//!   (defaulting to `<input_stem>.frasm`, or `stdout` for `-`), with optional interactive
//!   confidential redaction.
//! - `frameassembly update` checks for a newer release and updates the installed binary.
//! - `frameassembly version` prints the active `frameassembly` binary version.
//! - `frameassembly help [subcommand]` displays command usage and subcommand reference text.
//!
//! Global flags `-h`/`--help` and `-V`/`--version` are available at the root and on subcommands.

mod updater;

use clap::builder::PathBufValueParser;
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, ArgAction, Command, ValueHint};
use frameassembly::backend::{CompiledFrame, compile_program_with_metadata};
use frameassembly::inspect::format_packet_ladder_with_linktypes;
use frameassembly::parser::parse_program;
use frameassembly::pcap::{serialize_pcapng_with_linktypes, write_capture_file_with_linktypes};
use frameassembly::reverse::confidential::{
    ConfidentialInventory, ConfidentialOptions, apply_confidential_redaction,
    scan_confidential_inventory,
};
use frameassembly::reverse::{read_capture_bytes_for_show, reverse_pcap_file, reverse_pcap_reader};
use miette::{IntoDiagnostic, NamedSource, Result};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Maximum `.frasm` source byte size read by the CLI (`64 MiB`).
const MAX_CLI_FRASM_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum binary capture or `.frasm` stream size read by `frameassembly show` (`256 MiB`).
const MAX_CLI_SHOW_BYTES: u64 = 256 * 1024 * 1024;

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

/// Flag instructing Windows `BCryptGenRandom` to use the system-preferred CSPRNG.
#[cfg(windows)]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

/// Reads at most `max_bytes` from `reader`, returning an error if the stream exceeds `max_bytes`.
fn read_bounded_stream<R: io::Read>(reader: R, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)
        .into_diagnostic()?;
    if (buffer.len() as u64) > max_bytes {
        let safe_label = sanitize_terminal_text(label);
        return Err(miette::miette!(
            "Input '{safe_label}' exceeds maximum supported size of {max_bytes} bytes"
        ));
    }
    Ok(buffer)
}

/// Reads at most `max_bytes` from `stdin` (when `is_stdin` is `true`) or from `path` on disk.
fn read_bounded_input(path: &Path, is_stdin: bool, max_bytes: u64) -> Result<Vec<u8>> {
    if is_stdin {
        read_bounded_stream(io::stdin().lock(), max_bytes, "<stdin>")
    } else {
        let label = path.display().to_string();
        let input_file = File::open(path).into_diagnostic()?;
        read_bounded_stream(input_file, max_bytes, &label)
    }
}

/// Writes `bytes` to `stdout` and flushes, returning `Ok(false)` on `BrokenPipe` so piped Unix
/// invocations (`frameassembly show ... | head`) exit `0` cleanly instead of aborting.
fn write_stdout_checked(bytes: &[u8]) -> Result<bool> {
    let mut stdout = io::stdout().lock();
    if let Err(io_error) = stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        if io_error.kind() == io::ErrorKind::BrokenPipe {
            return Ok(false);
        }
        return Err(io_error).into_diagnostic();
    }
    Ok(true)
}

/// Writes a single newline-terminated line to `stdout`, returning `Ok(false)` on `BrokenPipe`.
fn println_stdout_checked(line: &str) -> Result<bool> {
    let mut line_buffer = String::with_capacity(line.len() + 1);
    line_buffer.push_str(line);
    line_buffer.push('\n');
    write_stdout_checked(line_buffer.as_bytes())
}

/// Strips untrusted ANSI escape sequences (7-bit/8-bit CSI, OSC, DCS/PM/APC/SOS, and ESC
/// sequences) plus remaining C0/C1 control characters (preserving `\n` and `\t`) to prevent
/// terminal injection on stdout/stderr.
fn sanitize_terminal_text(text: &str) -> String {
    let mut sanitized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // 7-bit CSI: ESC [ <params 0x30..=0x3F> <intermediates 0x20..=0x2F> <final 0x40..=0x7E>
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // 7-bit OSC / DCS / SOS / PM / APC: terminated by BEL (\x07), ESC \, or C1 ST (\u{009C})
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009c}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                // Other ESC sequences: skip optional intermediate bytes (0x20..=0x2F) and final byte (0x30..=0x7E)
                Some(next) if (' '..='~').contains(&next) => {
                    for seq_ch in chars.by_ref() {
                        if ('0'..='~').contains(&seq_ch) {
                            break;
                        }
                        if !(' '..='/').contains(&seq_ch) {
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        // 8-bit C1 CSI (\u{009B})
        if ch == '\u{009b}' {
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        // 8-bit C1 DCS (\u{0090}), SOS (\u{0098}), OSC (\u{009D}), PM (\u{009E}), APC (\u{009F})
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009d}' | '\u{009e}' | '\u{009f}'
        ) {
            while let Some(next) = chars.next() {
                if next == '\x07' || next == '\u{009c}' {
                    break;
                }
                if next == '\x1b' && chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            sanitized.push(ch);
        }
    }
    sanitized
}

/// Counts reversed packet statements inside `frasm` that carry an opaque `hexpayload "..."` modifier.
fn count_hexpayload_frames(frasm: &str) -> usize {
    frasm
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//") && line.contains(" hexpayload \""))
        .count()
}

/// Returns `true` when `left` and `right` refer to the same regular file on disk.
///
/// On Unix, compares `(dev, ino)` via `fs::metadata` (following symlinks and catching hardlinks)
/// while skipping refusal for non-regular files such as `/dev/null` and FIFOs.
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

/// Opens the controlling terminal input device (`/dev/tty` on Unix, `CONIN$` on Windows).
fn open_controlling_terminal() -> io::Result<File> {
    #[cfg(unix)]
    {
        File::open("/dev/tty")
    }
    #[cfg(windows)]
    {
        File::open("CONIN$")
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "controlling terminal device is unsupported on this platform",
        ))
    }
}

/// Verifies that an interactive terminal is attached for `reverse -c`/`--confidential`
/// confirmation prompts before generating `.frasm` output.
fn ensure_interactive_terminal(input_is_stdin: bool) -> Result<()> {
    if !io::stderr().is_terminal() {
        return Err(miette::miette!(
            "Flag '-c'/'--confidential' requires an interactive terminal (TTY) on stderr for confirmation prompts."
        ));
    }
    if input_is_stdin {
        let tty_is_attached =
            open_controlling_terminal().is_ok_and(|terminal_file| terminal_file.is_terminal());
        if !tty_is_attached {
            return Err(miette::miette!(
                "Flag '-c'/'--confidential' with stdin ('-') requires an interactive controlling terminal to read confirmation prompts."
            ));
        }
    } else if !io::stdin().is_terminal() {
        return Err(miette::miette!(
            "Flag '-c'/'--confidential' requires an interactive terminal (TTY) on stdin and stderr for confirmation prompts."
        ));
    }
    Ok(())
}

/// Generates a fresh 32-byte cryptographically secure random key from the OS CSPRNG.
fn generate_os_random_key() -> Result<[u8; 32]> {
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
        // SAFETY: Passing a null algorithm handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
        // directs Windows CNG to fill the valid mutable stack buffer `key` with `key_len`
        // cryptographically secure random bytes.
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
            "No supported OS CSPRNG available on this platform for '-c'/'--confidential'."
        ))
    }
}

/// Prompts a single `[Y/n]` confirmation question when `item_count > 0`, defaulting empty input
/// to `true` (`Y`), re-prompting on unrecognized input, and aborting cleanly on EOF.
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
        let bytes_read = reader.read_line(&mut response_line).into_diagnostic()?;
        if bytes_read == 0 {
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

/// Interactively prompts on `writer` for every non-zero confidential category in `inventory`,
/// reading `[Y/n]` replies from `reader`, and returns the resulting [`ConfidentialOptions`].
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

/// Nine-role `anstyle` terminal color palette used by `clap` help and usage diagnostics.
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

/// Detects whether the current process owns a standalone console created by Windows Explorer
/// (double-click or drag-and-drop onto `frameassembly.exe`) rather than an interactive shell.
#[cfg(windows)]
fn is_standalone_windows_console() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(lpdw_list: *mut u32, dw_process_count: u32) -> u32;
    }
    let mut process_ids = [0u32; 2];
    // SAFETY: `process_ids` points to a valid stack-allocated array of 2 `u32` values matching `dw_process_count = 2`.
    let process_count = unsafe { GetConsoleProcessList(process_ids.as_mut_ptr(), 2) };
    process_count == 1
}

/// Non-Windows targets never run inside a transient Windows Explorer console window.
#[cfg(not(windows))]
const fn is_standalone_windows_console() -> bool {
    false
}

/// Prompts the user to press Enter before closing a standalone Windows Explorer console window.
#[cfg(windows)]
fn pause_windows_console() {
    use std::io::{BufRead, Write};
    let _ = write!(std::io::stdout(), "\nPress Enter to close this window...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
}
/// Canonical list of top-level CLI subcommands.
const SUBCOMMANDS: [&str; 5] = ["show", "reverse", "update", "version", "help"];

/// Derives the default output path from `input` by replacing its extension with `default_ext`,
/// or appending `.default_ext` when `input` already ends with `default_ext` so the input file
/// is never overwritten in place.
fn derive_default_output_path(input: &Path, default_ext: &str) -> PathBuf {
    let has_same_ext = input
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(default_ext));
    if has_same_ext {
        let mut path_os = input.as_os_str().to_os_string();
        path_os.push(".");
        path_os.push(default_ext);
        PathBuf::from(path_os)
    } else {
        let candidate = input.with_extension(default_ext);
        if candidate == input {
            let mut path_os = input.as_os_str().to_os_string();
            path_os.push(".");
            path_os.push(default_ext);
            PathBuf::from(path_os)
        } else {
            candidate
        }
    }
}

/// Guards root compilation against passing a bare `.pcap`/`.pcapng` capture or overwriting a
/// `.frasm` source file via positional output or `-o`/`--output`.
fn check_cli_safety_guards<I, T>(args: I) -> std::result::Result<(), String>
where
    I: IntoIterator<Item = T>,
    T: AsRef<OsStr>,
{
    let mut positional: Vec<String> = Vec::new();
    let mut flag_output: Option<String> = None;
    let mut after_double_dash = false;
    let mut arg_iter = args.into_iter().skip(1);
    while let Some(raw_arg) = arg_iter.next() {
        let arg_text = raw_arg.as_ref().to_string_lossy();
        if !after_double_dash && arg_text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash {
            if arg_text == "-o" || arg_text == "--output" {
                let Some(next_value) = arg_iter.next() else {
                    return Ok(());
                };
                flag_output = Some(next_value.as_ref().to_string_lossy().into_owned());
                continue;
            }
            if let Some(inline_output) = arg_text.strip_prefix("--output=") {
                flag_output = Some(inline_output.to_owned());
                continue;
            }
            if let Some(inline_output) = arg_text.strip_prefix("-o")
                && !inline_output.is_empty()
            {
                flag_output = Some(inline_output.to_owned());
                continue;
            }
            if arg_text == "-c" || arg_text == "--confidential" {
                if positional.first().is_some_and(|first| first == "reverse") {
                    continue;
                }
                return Ok(());
            }
            if arg_text != "-" && arg_text.starts_with('-') {
                return Ok(());
            }
        }
        positional.push(arg_text.into_owned());
    }
    let Some(first_positional) = positional.first() else {
        return Ok(());
    };
    if after_double_dash || !SUBCOMMANDS.contains(&first_positional.as_str()) {
        let lower_input = first_positional.to_ascii_lowercase();
        if lower_input.ends_with(".pcap") || lower_input.ends_with(".pcapng") {
            let safe_input = sanitize_terminal_text(first_positional);
            return Err(format!(
                "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse {safe_input}"
            ));
        }
        if let Some(output_arg) = flag_output
            .as_deref()
            .or_else(|| positional.get(1).map(String::as_str))
            && output_arg.to_ascii_lowercase().ends_with(".frasm")
        {
            let safe_input = sanitize_terminal_text(first_positional);
            let safe_output = sanitize_terminal_text(output_arg);
            return Err(format!(
                "Refusing to write binary PCAP output to source file '{safe_output}'; specify a '.pcap' or '.pcapng' output path instead:\n  frameassembly {safe_input} [out.pcap]"
            ));
        }
    }
    Ok(())
}

/// Constructs the `clap::Command` definition for the `frameassembly` CLI.
fn build_cli() -> Command {
    Command::new("frameassembly")
        .version(env!("CARGO_PKG_VERSION"))
        .propagate_version(true)
        .about("Compile .frasm network traffic code to .pcap/.pcapng and reverse captures back to .frasm")
        .after_help(
            "Examples:\n  frameassembly demo.frasm\n  frameassembly show demo.frasm\n  frameassembly reverse capture.pcap\n\nLearn & docs: https://frameassembly-lang.dev/learn\nFeedback & protocol requests: https://github.com/SteveWinschel/FrameAssembly/issues",
        )
        .styles(CLI_STYLES)
        .subcommand_negates_reqs(true)
        .args_conflicts_with_subcommands(true)
        .arg_required_else_help(true)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .global(true)
                .help("Print help"),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .global(true)
                .help("Print version"),
        )
        .arg(
            Arg::new("input")
                .value_name("INPUT.frasm")
                .help("Path to the input .frasm file (or '-' for stdin)")
                .required(true)
                .index(1)
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .arg(
            Arg::new("output")
                .value_name("OUTPUT.pcap")
                .help("Optional output .pcap/.pcapng path (defaults to <input_stem>.pcap, or '-' for stdout PCAPNG)")
                .index(2)
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .arg(
            Arg::new("output_flag")
                .short('o')
                .long("output")
                .value_name("FILE")
                .help("Output .pcap/.pcapng path (or '-' for stdout PCAPNG)")
                .conflicts_with("output")
                .value_hint(ValueHint::FilePath)
                .value_parser(PathBufValueParser::new()),
        )
        .subcommand(
            Command::new("show")
                .about("Validate a .frasm file or inspect a .pcap/.pcapng capture (or '-' for stdin) without writing a file")
                .disable_help_flag(true)
                .disable_version_flag(true)
                .arg(
                    Arg::new("input")
                        .value_name("INPUT.frasm")
                        .help("Path to the input .frasm or .pcap/.pcapng file (or '-' for stdin)")
                        .required(true)
                        .index(1)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                ),
        )
        .subcommand(
            Command::new("reverse")
                .about("Reverse a .pcap or .pcapng capture file into .frasm code")
                .disable_help_flag(true)
                .disable_version_flag(true)
                .arg(
                    Arg::new("input")
                        .value_name("INPUT.pcap")
                        .help("Path to the input .pcap or .pcapng capture file (or '-' for stdin)")
                        .required(true)
                        .index(1)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("output")
                        .value_name("OUTPUT.frasm")
                        .help("Optional output .frasm path (defaults to <input_stem>.frasm, or '-' for stdout)")
                        .index(2)
                        .value_hint(ValueHint::FilePath)
                        .value_parser(PathBufValueParser::new()),
                )
                .arg(
                    Arg::new("output_flag")
                        .short('o')
                        .long("output")
                        .value_name("FILE")
                        .help("Output .frasm path (or '-' for stdout)")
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
                ),
        )
        .subcommand(
            Command::new("update")
                .about("Update frameassembly to the newest release")
                .disable_help_flag(true)
                .disable_version_flag(true),
        )
        .subcommand(
            Command::new("version")
                .about("Print the FrameAssembly version")
                .disable_help_flag(true)
                .disable_version_flag(true),
        )
}

/// Executes the parsed CLI invocation for `raw_args`.
fn run_cli(raw_args: Vec<OsString>) -> Result<()> {
    if let Err(hint) = check_cli_safety_guards(&raw_args) {
        return Err(miette::miette!("{hint}"));
    }

    let mut matches = match build_cli().try_get_matches_from(raw_args) {
        Ok(parsed_matches) => parsed_matches,
        Err(clap_error) => {
            if clap_error.kind() == clap::error::ErrorKind::DisplayVersion {
                let _ = println_stdout_checked(&format!(
                    "frameassembly {}",
                    env!("CARGO_PKG_VERSION")
                ))?;
                return Ok(());
            }
            #[cfg(windows)]
            if is_standalone_windows_console() {
                let _ = clap_error.print();
                pause_windows_console();
                std::process::exit(clap_error.exit_code());
            }
            clap_error.exit();
        }
    };
    match matches.remove_subcommand() {
        Some((subcommand_name, mut subcommand_matches)) => match subcommand_name.as_str() {
            "update" => updater::run_update(),
            "version" => {
                let _ = println_stdout_checked(&format!(
                    "frameassembly {}",
                    env!("CARGO_PKG_VERSION")
                ))?;
                Ok(())
            }
            "reverse" => {
                let input_path = subcommand_matches
                    .remove_one::<PathBuf>("input")
                    .ok_or_else(|| miette::miette!("Missing input .pcap / .pcapng file"))?;
                let input_is_stdin = input_path == Path::new("-");
                let positional_output = subcommand_matches.remove_one::<PathBuf>("output");
                let flag_output = subcommand_matches.remove_one::<PathBuf>("output_flag");
                let output_path = flag_output.or(positional_output);
                let confidential_mode = subcommand_matches.get_flag("confidential");
                let output_is_stdout = match &output_path {
                    Some(path) => path == Path::new("-"),
                    None => input_is_stdin,
                };
                let resolved_out_file = if output_is_stdout {
                    None
                } else {
                    let candidate = output_path
                        .unwrap_or_else(|| derive_default_output_path(&input_path, "frasm"));
                    if candidate
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .is_some_and(|extension| {
                            extension.eq_ignore_ascii_case("pcap")
                                || extension.eq_ignore_ascii_case("pcapng")
                        })
                    {
                        return Err(miette::miette!(
                            "Refusing to write .frasm source code to capture path '{}'; specify a '.frasm' output path instead",
                            sanitize_terminal_text(&candidate.display().to_string())
                        ));
                    }
                    if !input_is_stdin && paths_refer_to_same_file(&input_path, &candidate) {
                        return Err(miette::miette!(
                            "Refusing to overwrite input capture '{}' in place; specify a distinct '.frasm' output path",
                            sanitize_terminal_text(&input_path.display().to_string())
                        ));
                    }
                    Some(candidate)
                };

                if confidential_mode {
                    ensure_interactive_terminal(input_is_stdin)?;
                }

                let reverse_output = if input_is_stdin {
                    let stdin = io::stdin();
                    reverse_pcap_reader(stdin.lock()).map_err(|reverse_error| {
                        miette::miette!("reverse error: {reverse_error}")
                    })?
                } else {
                    reverse_pcap_file(&input_path).map_err(|reverse_error| {
                        miette::miette!("reverse error: {reverse_error}")
                    })?
                };
                for warning in &reverse_output.warnings {
                    eprintln!("Warning: {}", sanitize_terminal_text(warning));
                }

                let frasm_output = if confidential_mode {
                    let inventory = scan_confidential_inventory(&reverse_output.frasm).map_err(
                        |scan_error| miette::miette!("confidential scan error: {scan_error}"),
                    )?;
                    if !inventory.has_any() {
                        eprintln!(
                            "Note: 0 confidential address, identity, credential, or payload items detected."
                        );
                        reverse_output.frasm
                    } else {
                        let key = generate_os_random_key()?;
                        let mut stderr = io::stderr().lock();
                        let confidential_options = if input_is_stdin {
                            let terminal_file = open_controlling_terminal().into_diagnostic()?;
                            let mut terminal_reader = io::BufReader::new(terminal_file);
                            prompt_confidential_options(
                                &inventory,
                                key,
                                &mut terminal_reader,
                                &mut stderr,
                            )?
                        } else {
                            let mut stdin_reader = io::stdin().lock();
                            prompt_confidential_options(
                                &inventory,
                                key,
                                &mut stdin_reader,
                                &mut stderr,
                            )?
                        };
                        drop(stderr);
                        apply_confidential_redaction(&reverse_output.frasm, &confidential_options)
                            .map_err(|redact_error| {
                            miette::miette!("confidential redaction error: {redact_error}")
                        })?
                    }
                } else {
                    reverse_output.frasm
                };

                let hexpayload_frames = count_hexpayload_frames(&frasm_output);
                if hexpayload_frames > 0 {
                    eprintln!(
                        "Note: {hexpayload_frames} reversed packet(s) contain raw 'hexpayload' bytes — inspect hex payloads if redacting confidential data."
                    );
                }
                if let Some(out_file) = resolved_out_file {
                    fs::write(&out_file, &frasm_output).into_diagnostic()?;
                    let _ = println_stdout_checked(&format!(
                        "Wrote {} ({} host(s), {} packet(s) reversed from {})",
                        sanitize_terminal_text(&out_file.display().to_string()),
                        reverse_output.host_count,
                        reverse_output.packet_count,
                        sanitize_terminal_text(&input_path.display().to_string()),
                    ))?;
                } else if write_stdout_checked(frasm_output.as_bytes())? {
                    let safe_input = if input_is_stdin {
                        String::from("<stdin>")
                    } else {
                        sanitize_terminal_text(&input_path.display().to_string())
                    };
                    eprintln!(
                        "Wrote <stdout> ({} host(s), {} packet(s) reversed from {safe_input})",
                        reverse_output.host_count, reverse_output.packet_count,
                    );
                }
                Ok(())
            }
            "show" => {
                let file_path = subcommand_matches
                    .remove_one::<PathBuf>("input")
                    .ok_or_else(|| miette::miette!("Missing input .frasm or capture file"))?;
                let is_stdin = file_path == Path::new("-");
                let raw_bytes = read_bounded_input(&file_path, is_stdin, MAX_CLI_SHOW_BYTES)?;
                let extension_is_capture = !is_stdin
                    && file_path
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .is_some_and(|extension| {
                            extension.eq_ignore_ascii_case("pcap")
                                || extension.eq_ignore_ascii_case("pcapng")
                        });
                if extension_is_capture || is_capture_magic(&raw_bytes) {
                    let (packets, warnings) = read_capture_bytes_for_show(&raw_bytes)
                        .map_err(|show_error| miette::miette!("show error: {show_error}"))?;
                    for warning in &warnings {
                        eprintln!("Warning: {}", sanitize_terminal_text(warning));
                    }
                    if packets.is_empty() {
                        eprintln!("Warning: capture contains 0 frames.");
                    }
                    let frames: Vec<(Vec<u8>, u64, u32)> = packets
                        .into_iter()
                        .map(|packet| (packet.raw_eth_frame, packet.timestamp_ns, packet.linktype))
                        .collect();
                    let ladder =
                        sanitize_terminal_text(&format_packet_ladder_with_linktypes(&frames, &[]));
                    let _ = write_stdout_checked(ladder.as_bytes())?;
                    return Ok(());
                }

                let file_display = if is_stdin {
                    String::from("<stdin>")
                } else {
                    file_path.display().to_string()
                };
                if (raw_bytes.len() as u64) > MAX_CLI_FRASM_BYTES {
                    let safe_display = sanitize_terminal_text(&file_display);
                    return Err(miette::miette!(
                        "Input '{safe_display}' exceeds maximum supported .frasm size of {MAX_CLI_FRASM_BYTES} bytes"
                    ));
                }
                let source_code = String::from_utf8(raw_bytes).into_diagnostic()?;
                let program = parse_program(&source_code).map_err(|parse_error| {
                    miette::Report::new(parse_error)
                        .with_source_code(NamedSource::new(file_display, source_code.clone()))
                })?;
                let ast_protocols = program.emitted_protocols();
                let (compiled_frames, _) = compile_program_with_metadata(&program)
                    .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
                let frames: Vec<(Vec<u8>, u64, u32)> = compiled_frames
                    .into_iter()
                    .map(|frame| (frame.data, frame.timestamp_ns, frame.linktype))
                    .collect();
                if frames.is_empty() {
                    eprintln!(
                        "Warning: 0 packets emitted — check that 'compile {{ ... }}' invokes a flow or packet statement."
                    );
                }
                let ladder = sanitize_terminal_text(&format_packet_ladder_with_linktypes(
                    &frames,
                    &ast_protocols,
                ));
                let _ = write_stdout_checked(ladder.as_bytes())?;
                Ok(())
            }
            _ => unreachable!("clap enforces known subcommands"),
        },
        None => {
            let file_path = matches
                .remove_one::<PathBuf>("input")
                .ok_or_else(|| miette::miette!("Missing input .frasm file"))?;
            let input_is_stdin = file_path == Path::new("-");
            let positional_output = matches.remove_one::<PathBuf>("output");
            let flag_output = matches.remove_one::<PathBuf>("output_flag");
            let output_pcap = flag_output.or(positional_output).unwrap_or_else(|| {
                if input_is_stdin {
                    PathBuf::from("-")
                } else {
                    derive_default_output_path(&file_path, "pcap")
                }
            });
            let output_is_stdout = output_pcap == Path::new("-");
            if !output_is_stdout
                && output_pcap
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("frasm"))
            {
                return Err(miette::miette!(
                    "Refusing to write binary PCAP output to source file '{}'; specify a '.pcap' or '.pcapng' output path instead",
                    sanitize_terminal_text(&output_pcap.display().to_string())
                ));
            }
            if !input_is_stdin
                && !output_is_stdout
                && paths_refer_to_same_file(&file_path, &output_pcap)
            {
                return Err(miette::miette!(
                    "Refusing to overwrite input file '{}' in place; specify a distinct '.pcap' or '.pcapng' output path",
                    sanitize_terminal_text(&file_path.display().to_string())
                ));
            }

            let file_display = if input_is_stdin {
                String::from("<stdin>")
            } else {
                file_path.display().to_string()
            };
            let raw_bytes = read_bounded_input(&file_path, input_is_stdin, MAX_CLI_FRASM_BYTES)?;
            if is_capture_magic(&raw_bytes) {
                let safe_display = sanitize_terminal_text(&file_display);
                return Err(miette::miette!(
                    "Direct capture invocation is not supported for binary capture '{safe_display}'; use 'frameassembly reverse {safe_display}' or 'frameassembly show {safe_display}' instead"
                ));
            }
            let source_code = String::from_utf8(raw_bytes).into_diagnostic()?;
            let program = parse_program(&source_code).map_err(|parse_error| {
                miette::Report::new(parse_error)
                    .with_source_code(NamedSource::new(file_display, source_code.clone()))
            })?;
            let (compiled_frames, hosts) = compile_program_with_metadata(&program)
                .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
            let packet_count = compiled_frames.len();
            let frame_records: Vec<(Vec<u8>, u64, Option<String>, u32)> = compiled_frames
                .into_iter()
                .map(|frame: CompiledFrame| {
                    (
                        frame.data,
                        frame.timestamp_ns,
                        frame.comment,
                        frame.linktype,
                    )
                })
                .collect();

            let parsed_banner = if program.flows.is_empty() {
                format!("Successfully parsed {} hosts", program.hosts.len())
            } else {
                format!(
                    "Successfully parsed {} hosts, {} flows",
                    program.hosts.len(),
                    program.flows.len(),
                )
            };

            if output_is_stdout {
                let pcapng_bytes = serialize_pcapng_with_linktypes(&frame_records, &hosts)
                    .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
                eprintln!("{parsed_banner}");
                if packet_count == 0 {
                    eprintln!("Warning: 0 packets emitted — capture contains header only.");
                }
                if write_stdout_checked(&pcapng_bytes)? {
                    eprintln!("Wrote <stdout> ({packet_count} packet(s), pcapng)");
                }
            } else {
                let output_pcap_str = output_pcap.to_string_lossy();
                let format_label = if output_pcap_str.len() >= 5
                    && output_pcap_str.as_bytes()[output_pcap_str.len() - 5..]
                        .eq_ignore_ascii_case(b".pcap")
                {
                    "classic pcap"
                } else {
                    "pcapng"
                };
                write_capture_file_with_linktypes(&frame_records, &hosts, &output_pcap_str)
                    .map_err(|compile_error| miette::miette!("compile error: {compile_error}"))?;
                if packet_count == 0 {
                    eprintln!("Warning: 0 packets emitted — capture contains header only.");
                }
                if println_stdout_checked(&parsed_banner)? {
                    let safe_output = sanitize_terminal_text(&output_pcap_str);
                    let _ = println_stdout_checked(&format!(
                        "Wrote {safe_output} ({packet_count} packet(s), {format_label})"
                    ))?;
                }
            }
            Ok(())
        }
    }
}

/// Entry point for the `frameassembly` CLI binary.
///
/// # Errors
/// Returns a [`miette::Result`] error if CLI positional safety guards trigger, the input file
/// cannot be read, parsing/validation/decompilation fails, or writing the output file fails.
fn main() -> Result<()> {
    updater::cleanup_stale_windows_old_exe();
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    #[cfg(windows)]
    if is_standalone_windows_console() {
        if raw_args.len() <= 1 {
            println!(
                "FrameAssembly {} (.frasm <-> .pcap / .pcapng)\n\n\
                 Quickstart (PowerShell / Command Prompt):\n  \
                   frameassembly demo.frasm              Compile .frasm code to demo.pcap\n  \
                   frameassembly show demo.frasm         Inspect the packet ladder table\n  \
                   frameassembly reverse capture.pcap    Reverse a .pcap/.pcapng to capture.frasm\n\n\
                 Drag-and-drop tip:\n  \
                   Drag any .frasm file onto frameassembly.exe to compile <name>.pcap,\n  \
                   or drag any .pcap / .pcapng file onto frameassembly.exe to reverse <name>.frasm.",
                env!("CARGO_PKG_VERSION")
            );
            pause_windows_console();
            return Ok(());
        }
        let result = if raw_args.len() == 2 {
            let first_arg = raw_args[1].to_string_lossy().to_ascii_lowercase();
            if first_arg.ends_with(".pcap") || first_arg.ends_with(".pcapng") {
                run_cli(vec![
                    raw_args[0].clone(),
                    OsString::from("reverse"),
                    raw_args[1].clone(),
                ])
            } else {
                run_cli(raw_args)
            }
        } else {
            run_cli(raw_args)
        };
        match result {
            Ok(()) => {
                pause_windows_console();
                return Ok(());
            }
            Err(run_error) => {
                eprintln!("{run_error:?}");
                pause_windows_console();
                std::process::exit(1);
            }
        }
    }
    let _ = is_standalone_windows_console();
    run_cli(raw_args)
}

/// Unit tests for default root compilation, five subcommands (`show`, `reverse`, `update`,
/// `version`, `help`), visible global flags, `-o`/`--output`, `-c`/`--confidential` prompting,
/// CLI safety guards, and packet ladder formatting.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use frameassembly::inspect::format_packet_ladder;

    /// Validates that the `clap::Command` configuration has no conflicting flags, duplicate indices, or invalid defaults.
    #[test]
    fn verify_cli_invariants() {
        build_cli().debug_assert();
    }

    /// Verifies `derive_default_output_path` stem matching and collision avoidance for `.pcap` and `.frasm`.
    #[test]
    fn test_derive_default_output_path() {
        assert_eq!(
            derive_default_output_path(Path::new("example.frasm"), "pcap"),
            PathBuf::from("example.pcap")
        );
        assert_eq!(
            derive_default_output_path(Path::new("dir/test.frasm"), "pcap"),
            PathBuf::from("dir/test.pcap")
        );
        assert_eq!(
            derive_default_output_path(Path::new("already.pcap"), "pcap"),
            PathBuf::from("already.pcap.pcap")
        );
        assert_eq!(
            derive_default_output_path(Path::new("example.pcap"), "frasm"),
            PathBuf::from("example.frasm")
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

    /// Verifies that default root `.frasm` compilation and the five subcommands (`show`,
    /// `reverse`, `update`, `version`, `help`) advertise visible `-h`/`--help`, `-V`/`--version`,
    /// `-o`/`--output` (root and `reverse` only), and `-c`/`--confidential` (`reverse` only), and
    /// enforce `conflicts_with` between `-o`/`--output` and positional output paths.
    #[test]
    fn test_cli_default_compile_subcommands_and_visible_flags() {
        let mut command = build_cli();
        assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
        let help_text = command.render_help().to_string();
        assert!(
            help_text.contains("<INPUT.frasm>") && help_text.contains("[OUTPUT.pcap]"),
            "root help text should advertise positional <INPUT.frasm> [OUTPUT.pcap]:\n{help_text}"
        );
        assert!(
            help_text.contains("Examples:")
                && help_text.contains("frameassembly demo.frasm")
                && help_text.contains("frameassembly show demo.frasm")
                && help_text.contains("frameassembly reverse capture.pcap"),
            "root help text should include copy-paste examples:\n{help_text}"
        );
        for subcommand_name in SUBCOMMANDS {
            assert!(
                help_text.contains(subcommand_name),
                "root help text should list subcommand '{subcommand_name}':\n{help_text}"
            );
        }
        for visible_flag in ["-h", "--help", "-V", "--version", "-o", "--output"] {
            assert!(
                help_text.contains(visible_flag),
                "root help text must advertise '{visible_flag}':\n{help_text}"
            );
        }
        for omitted in ["-c", "--confidential", "DSL", ".fasm"] {
            assert!(
                !help_text.contains(omitted),
                "root help text must not expose '{omitted}':\n{help_text}"
            );
        }
        assert!(help_text.contains("https://frameassembly-lang.dev/learn"));
        assert!(help_text.contains("https://github.com/SteveWinschel/FrameAssembly/issues"));

        for subcommand_name in ["show", "reverse", "update", "version"] {
            let subcommand_help = command
                .find_subcommand_mut(subcommand_name)
                .expect("subcommand exists")
                .render_help()
                .to_string();
            for visible_flag in ["-h", "--help", "-V", "--version"] {
                assert!(
                    subcommand_help.contains(visible_flag),
                    "subcommand '{subcommand_name}' help must show '{visible_flag}':\n{subcommand_help}"
                );
            }
            if subcommand_name == "reverse" {
                for reverse_flag in ["-o", "--output", "-c", "--confidential"] {
                    assert!(
                        subcommand_help.contains(reverse_flag),
                        "reverse help must show '{reverse_flag}':\n{subcommand_help}"
                    );
                }
            } else {
                for disallowed_flag in ["--output", "--confidential"] {
                    assert!(
                        !subcommand_help.contains(disallowed_flag),
                        "subcommand '{subcommand_name}' help must omit '{disallowed_flag}':\n{subcommand_help}"
                    );
                }
            }
        }

        // Global `-h`/`--help` and `-V`/`--version` on root and subcommands
        for help_args in [
            ["frameassembly", "-h"].as_slice(),
            ["frameassembly", "--help"].as_slice(),
            ["frameassembly", "show", "-h"].as_slice(),
            ["frameassembly", "reverse", "--help"].as_slice(),
            ["frameassembly", "update", "-h"].as_slice(),
            ["frameassembly", "version", "--help"].as_slice(),
        ] {
            let help_error = build_cli()
                .try_get_matches_from(help_args.iter().copied())
                .expect_err("help flag exits via DisplayHelp");
            assert_eq!(help_error.kind(), ErrorKind::DisplayHelp, "{help_args:?}");
        }

        for version_args in [
            ["frameassembly", "-V"].as_slice(),
            ["frameassembly", "--version"].as_slice(),
            ["frameassembly", "show", "-V"].as_slice(),
            ["frameassembly", "reverse", "--version"].as_slice(),
            ["frameassembly", "update", "-V"].as_slice(),
            ["frameassembly", "version", "-V"].as_slice(),
        ] {
            let version_error = build_cli()
                .try_get_matches_from(version_args.iter().copied())
                .expect_err("version flag exits via DisplayVersion");
            assert_eq!(
                version_error.kind(),
                ErrorKind::DisplayVersion,
                "{version_args:?}"
            );
        }

        let no_args_error = build_cli()
            .try_get_matches_from(["frameassembly"])
            .expect_err("zero args should render help");
        assert_eq!(
            no_args_error.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );

        let root_default = build_cli()
            .try_get_matches_from(["frameassembly", "demo.frasm"])
            .expect("default root compile with 1 arg should parse");
        assert!(root_default.subcommand_name().is_none());
        assert_eq!(
            root_default.get_one::<PathBuf>("input"),
            Some(&PathBuf::from("demo.frasm"))
        );
        assert_eq!(root_default.get_one::<PathBuf>("output"), None);
        assert_eq!(root_default.get_one::<PathBuf>("output_flag"), None);

        let root_explicit = build_cli()
            .try_get_matches_from(["frameassembly", "demo.frasm", "custom.pcap"])
            .expect("default root compile with 2 positional args should parse");
        assert_eq!(
            root_explicit.get_one::<PathBuf>("input"),
            Some(&PathBuf::from("demo.frasm"))
        );
        assert_eq!(
            root_explicit.get_one::<PathBuf>("output"),
            Some(&PathBuf::from("custom.pcap"))
        );

        // `-o` / `--output` / `--output=` before and after input, plus `-o -`
        for (argv, expected_output) in [
            (
                ["frameassembly", "demo.frasm", "-o", "flag.pcap"].as_slice(),
                "flag.pcap",
            ),
            (
                ["frameassembly", "-o", "before.pcap", "demo.frasm"].as_slice(),
                "before.pcap",
            ),
            (
                ["frameassembly", "demo.frasm", "--output=eq.pcapng"].as_slice(),
                "eq.pcapng",
            ),
            (["frameassembly", "demo.frasm", "-o", "-"].as_slice(), "-"),
        ] {
            let parsed = build_cli()
                .try_get_matches_from(argv.iter().copied())
                .expect("root -o/--output should parse");
            assert_eq!(
                parsed.get_one::<PathBuf>("input"),
                Some(&PathBuf::from("demo.frasm"))
            );
            assert_eq!(
                parsed.get_one::<PathBuf>("output_flag"),
                Some(&PathBuf::from(expected_output))
            );
        }

        // `conflicts_with`: `-o`/`--output` + positional output must conflict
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
        ] {
            let conflict_error = build_cli()
                .try_get_matches_from(conflict_argv.iter().copied())
                .expect_err("-o/--output must conflict with positional output");
            assert_eq!(
                conflict_error.kind(),
                ErrorKind::ArgumentConflict,
                "{conflict_argv:?}"
            );
        }

        let show_matches = build_cli()
            .try_get_matches_from(["frameassembly", "show", "demo.frasm"])
            .expect("show subcommand should parse");
        assert_eq!(
            show_matches
                .subcommand_matches("show")
                .and_then(|sub_matches| sub_matches.get_one::<PathBuf>("input")),
            Some(&PathBuf::from("demo.frasm"))
        );

        let reverse_matches = build_cli()
            .try_get_matches_from([
                "frameassembly",
                "reverse",
                "-c",
                "traces/cap.pcapng",
                "--output=traces/cap.frasm",
            ])
            .expect("reverse subcommand with -c and --output should parse");
        let reverse_sub = reverse_matches
            .subcommand_matches("reverse")
            .expect("reverse matched");
        assert!(reverse_sub.get_flag("confidential"));
        assert_eq!(
            reverse_sub.get_one::<PathBuf>("input"),
            Some(&PathBuf::from("traces/cap.pcapng"))
        );
        assert_eq!(
            reverse_sub.get_one::<PathBuf>("output_flag"),
            Some(&PathBuf::from("traces/cap.frasm"))
        );

        let reverse_long_flag = build_cli()
            .try_get_matches_from([
                "frameassembly",
                "reverse",
                "traces/cap.pcapng",
                "traces/cap.frasm",
                "--confidential",
            ])
            .expect("reverse subcommand with positional output and --confidential should parse");
        let reverse_long_sub = reverse_long_flag
            .subcommand_matches("reverse")
            .expect("reverse matched");
        assert!(reverse_long_sub.get_flag("confidential"));
        assert_eq!(
            reverse_long_sub.get_one::<PathBuf>("output"),
            Some(&PathBuf::from("traces/cap.frasm"))
        );

        let update_matches = build_cli()
            .try_get_matches_from(["frameassembly", "update"])
            .expect("update subcommand should parse");
        assert!(update_matches.subcommand_matches("update").is_some());

        let version_matches = build_cli()
            .try_get_matches_from(["frameassembly", "version"])
            .expect("version subcommand should parse");
        assert!(version_matches.subcommand_matches("version").is_some());
    }

    /// Verifies that CLI safety guards reject bare `.pcap`/`.pcapng` root invocations and `.frasm`
    /// output paths (positional and via `-o`/`--output`/`--output=`), while permitting valid root
    /// and subcommand invocations and letting `clap` reject unknown flags (`-c` outside `reverse`,
    /// `--show`, `--reverse`).
    #[test]
    fn test_cli_safety_guards_and_clap_flag_rejection() {
        let bare_pcap = check_cli_safety_guards(["frameassembly", "trace.pcap"])
            .expect_err("bare .pcap should trigger reverse hint");
        assert_eq!(
            bare_pcap,
            "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse trace.pcap"
        );

        let bare_pcap_with_output =
            check_cli_safety_guards(["frameassembly", "-o", "out.pcap", "trace.pcap"])
                .expect_err(".pcap with leading -o should still trigger reverse hint");
        assert!(bare_pcap_with_output.contains("frameassembly reverse trace.pcap"));

        let bare_pcapng = check_cli_safety_guards(["frameassembly", "trace.pcapng"])
            .expect_err("bare .pcapng should trigger reverse hint");
        assert_eq!(
            bare_pcapng,
            "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse trace.pcapng"
        );

        for frasm_out_args in [
            ["frameassembly", "a.frasm", "b.frasm"].as_slice(),
            ["frameassembly", "a.frasm", "-o", "b.frasm"].as_slice(),
            ["frameassembly", "-o", "b.frasm", "a.frasm"].as_slice(),
            ["frameassembly", "a.frasm", "--output", "b.frasm"].as_slice(),
            ["frameassembly", "a.frasm", "--output=b.frasm"].as_slice(),
            ["frameassembly", "--output=b.frasm", "a.frasm"].as_slice(),
            ["frameassembly", "-ob.frasm", "a.frasm"].as_slice(),
        ] {
            let guard_message = check_cli_safety_guards(frasm_out_args.iter().copied())
                .expect_err(".frasm output should be rejected to protect source file");
            assert_eq!(
                guard_message,
                "Refusing to write binary PCAP output to source file 'b.frasm'; specify a '.pcap' or '.pcapng' output path instead:\n  frameassembly a.frasm [out.pcap]",
                "{frasm_out_args:?}"
            );
        }

        let stdin_bad_out = check_cli_safety_guards(["frameassembly", "-", "b.frasm"])
            .expect_err("- input with .frasm output should be rejected");
        assert!(stdin_bad_out.contains("b.frasm"));

        let stdin_bad_flag_out = check_cli_safety_guards(["frameassembly", "-o", "b.frasm", "-"])
            .expect_err("- input with -o b.frasm should be rejected");
        assert!(stdin_bad_flag_out.contains("b.frasm"));

        for flag_invocation in [
            ["frameassembly", "-c", "demo.frasm"].as_slice(),
            ["frameassembly", "--confidential", "demo.frasm"].as_slice(),
            ["frameassembly", "show", "-o", "out.txt", "demo.frasm"].as_slice(),
            ["frameassembly", "show", "-c", "demo.frasm"].as_slice(),
            ["frameassembly", "--show", "demo.frasm"].as_slice(),
            ["frameassembly", "--reverse", "trace.pcap"].as_slice(),
        ] {
            assert!(check_cli_safety_guards(flag_invocation.iter().copied()).is_ok());
            let clap_error = build_cli()
                .try_get_matches_from(flag_invocation.iter().copied())
                .expect_err("clap should reject unknown flag");
            assert_eq!(
                clap_error.kind(),
                ErrorKind::UnknownArgument,
                "{flag_invocation:?}"
            );
        }

        assert!(check_cli_safety_guards(["frameassembly", "demo.frasm"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "demo.frasm", "out.pcap"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "demo.frasm", "-o", "out.pcap"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "-o", "-", "demo.frasm"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "reverse", "a.pcap", "a.frasm"]).is_ok());
        assert!(
            check_cli_safety_guards(["frameassembly", "reverse", "-c", "a.pcap", "-o", "a.frasm"])
                .is_ok()
        );
        assert!(
            check_cli_safety_guards([
                "frameassembly",
                "reverse",
                "a.pcap",
                "--output=a.frasm",
                "--confidential"
            ])
            .is_ok()
        );
        assert!(check_cli_safety_guards(["frameassembly", "--version"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "-", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "show", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "reverse", "-", "-"]).is_ok());
    }

    /// Verifies `prompt_confidential_options` over in-memory `io::Cursor` streams: default Enter
    /// to `Y`, case-insensitive `y`/`yes`/`n`/`no`, re-prompting on unrecognized input, skipping
    /// zero-count categories, and aborting cleanly on unexpected EOF.
    #[test]
    fn test_prompt_confidential_options_interactive_flows() {
        let test_key = [0x42u8; 32];
        let full_inventory = ConfidentialInventory {
            ip_count: 4,
            mac_and_l2_count: 2,
            names_and_ids_count: 3,
            credentials_count: 1,
            payloads_and_bodies_count: 5,
        };
        // Enter (Y), "NO" (n), "maybe" (re-prompt) + "yes" (Y), "n" (n), "Y" (Y)
        let mut input_stream = io::Cursor::new(b"\nNO\nmaybe\nyes\nn\nY\n".as_slice());
        let mut prompt_output = Vec::new();
        let selected = prompt_confidential_options(
            &full_inventory,
            test_key,
            &mut input_stream,
            &mut prompt_output,
        )
        .expect("interactive prompt sequence should succeed");
        assert_eq!(selected.key, test_key);
        assert!(selected.obfuscate_ips);
        assert!(!selected.obfuscate_macs_and_l2);
        assert!(selected.obfuscate_names_and_ids);
        assert!(!selected.redact_credentials);
        assert!(selected.cut_payloads_and_bodies);
        let rendered_prompts = String::from_utf8(prompt_output).expect("valid UTF-8 prompts");
        assert!(rendered_prompts.contains("4 IP address/subnet occurrence(s)"));
        assert!(rendered_prompts.contains("2 MAC address/L2 discovery field(s)"));
        assert!(rendered_prompts.contains("Please enter 'y' (yes) or 'n' (no)."));

        // Zero-count categories must be skipped without prompting.
        let partial_inventory = ConfidentialInventory {
            ip_count: 0,
            mac_and_l2_count: 0,
            names_and_ids_count: 2,
            credentials_count: 0,
            payloads_and_bodies_count: 0,
        };
        let mut partial_input = io::Cursor::new(b"n\n".as_slice());
        let mut partial_output = Vec::new();
        let partial_selected = prompt_confidential_options(
            &partial_inventory,
            test_key,
            &mut partial_input,
            &mut partial_output,
        )
        .expect("partial prompt should succeed");
        assert!(!partial_selected.obfuscate_ips);
        assert!(!partial_selected.obfuscate_macs_and_l2);
        assert!(!partial_selected.obfuscate_names_and_ids);
        assert!(!partial_selected.redact_credentials);
        assert!(!partial_selected.cut_payloads_and_bodies);
        let partial_rendered = String::from_utf8(partial_output).expect("valid UTF-8");
        assert!(!partial_rendered.contains("IP address"));
        assert!(partial_rendered.contains("2 hostname, domain, URI, or subscriber ID field(s)"));

        // Unexpected EOF must abort cleanly.
        let mut eof_input = io::Cursor::new(b"".as_slice());
        let mut eof_output = Vec::new();
        let eof_error = prompt_confidential_options(
            &partial_inventory,
            test_key,
            &mut eof_input,
            &mut eof_output,
        )
        .expect_err("EOF must abort confirmation");
        assert!(
            eof_error
                .to_string()
                .contains("Aborted: end of input while awaiting confirmation.")
        );
    }

    /// Verifies `generate_os_random_key` succeeds and produces distinct 32-byte CSPRNG outputs.
    #[test]
    fn test_generate_os_random_key_returns_distinct_keys() {
        let first_key = generate_os_random_key().expect("first OS CSPRNG key");
        let second_key = generate_os_random_key().expect("second OS CSPRNG key");
        assert_ne!(first_key, second_key);
    }

    /// Verifies packet ladder rendering and binary capture `show` ladder inspection.
    #[test]
    fn test_packet_ladder_strict_lowercase_frasm() {
        let sample = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\nflow f(c, s) {\n    c -> s tcp srcport 50000 dstport 443 syn wait 5ms\n    c <- s tcp syn ack wait 5ms\n}\ncompile { f(a, b) }";
        let program = parse_program(sample).expect("sample should parse");
        let (compiled_frames, _) =
            compile_program_with_metadata(&program).expect("sample should compile");
        let frames: Vec<(Vec<u8>, u64)> = compiled_frames
            .into_iter()
            .map(|frame| (frame.data, frame.timestamp_ns))
            .collect();
        let ladder = format_packet_ladder(&frames, &program.emitted_protocols());
        assert!(ladder.contains("Source -> Destination"));
        assert!(ladder.contains("Protocol"));
        assert!(ladder.contains("TCP"));
        assert!(ladder.contains("0.000"));
        assert!(ladder.contains("5.000"));

        let pcapng = frameassembly::pcap::serialize_pcapng(&frames).expect("serialize pcapng");
        let (show_packets, warnings) =
            read_capture_bytes_for_show(&pcapng).expect("show capture decode");
        assert!(warnings.is_empty());
        assert_eq!(show_packets.len(), 2);
        let raw_frames: Vec<(Vec<u8>, u64, u32)> = show_packets
            .into_iter()
            .map(|packet| (packet.raw_eth_frame, packet.timestamp_ns, packet.linktype))
            .collect();
        let capture_ladder = format_packet_ladder_with_linktypes(&raw_frames, &[]);
        assert!(capture_ladder.contains("10.0.0.1 -> 10.0.0.2"));

        let mctp_sample = "host bmc { mac 02:00:00:00:00:01 }\nhost nic { mac 02:00:00:00:00:02 }\ncompile { bmc -> nic pldm }";
        let mctp_prog = parse_program(mctp_sample).expect("mctp sample should parse");
        let (mctp_compiled, mctp_hosts) =
            compile_program_with_metadata(&mctp_prog).expect("mctp sample should compile");
        let mctp_records: Vec<(Vec<u8>, u64, Option<String>, u32)> = mctp_compiled
            .into_iter()
            .map(|frame| {
                (
                    frame.data,
                    frame.timestamp_ns,
                    frame.comment,
                    frame.linktype,
                )
            })
            .collect();
        let mctp_pcapng =
            serialize_pcapng_with_linktypes(&mctp_records, &mctp_hosts).expect("mctp pcapng");
        let (mctp_show_packets, mctp_warnings) =
            read_capture_bytes_for_show(&mctp_pcapng).expect("mctp show capture decode");
        assert!(mctp_warnings.is_empty());
        let mctp_ladder_frames: Vec<(Vec<u8>, u64, u32)> = mctp_show_packets
            .into_iter()
            .map(|packet| (packet.raw_eth_frame, packet.timestamp_ns, packet.linktype))
            .collect();
        let mctp_capture_ladder = format_packet_ladder_with_linktypes(&mctp_ladder_frames, &[]);
        assert!(
            mctp_capture_ladder.contains("EID ") && mctp_capture_ladder.contains("PLDM"),
            "binary capture show ladder must preserve LINUX_SLL2 MCTP linktype:\n{mctp_capture_ladder}"
        );
    }

    /// Verifies ANSI CSI/OSC/DCS and C0/C1 terminal sanitization, `hexpayload` frame counting, and bounded stream reads.
    #[test]
    fn test_sanitize_terminal_hexpayload_count_and_bounded_stream() {
        assert_eq!(
            sanitize_terminal_text("bad\x1b[31m\x07\u{009b}text\nok\tcol"),
            "badext\nok\tcol"
        );
        assert_eq!(sanitize_terminal_text("a\x1b[31;1mred\x1b[0mb"), "aredb");
        assert_eq!(sanitize_terminal_text("x\x1b]52;c;ZXZpbA==\x07y"), "xy");
        assert_eq!(sanitize_terminal_text("x\x1b]0;title\x1b\\y"), "xy");
        assert_eq!(sanitize_terminal_text("x\u{009d}0;title\u{009c}y"), "xy");
        assert_eq!(sanitize_terminal_text("x\u{009b}31my"), "xy");
        assert_eq!(sanitize_terminal_text("x\x1bP1$rabc\x1b\\y"), "xy");
        assert_eq!(sanitize_terminal_text("x\x1b[12"), "x");
        assert_eq!(sanitize_terminal_text("x\x1b]52;c;abc"), "x");
        assert_eq!(
            sanitize_terminal_text("ok\tcol\nline2\r\x07\x7f"),
            "ok\tcol\nline2"
        );
        let sample = "// host1 -> host2 udp hexpayload \"deadbeef\"\n\
                      compile {\n\
                          host1 -> host2 dns query qname \"example.com\"\n\
                          host1 -> host2 udp hexpayload \"01020304\"\n\
                      }";
        assert_eq!(count_hexpayload_frames(sample), 1);
        assert!(read_bounded_stream(&b"abcd"[..], 4, "mem").is_ok());
        assert!(read_bounded_stream(&b"abcde"[..], 4, "mem").is_err());
    }

    /// Verifies Unix `(dev, ino)` same-file detection catches hardlinks and symlinks while
    /// allowing non-regular files such as `/dev/null` and distinct regular files.
    #[cfg(unix)]
    #[test]
    fn test_paths_refer_to_same_file_dev_ino_and_special_files() {
        /// Removes the unique test directory on drop.
        struct TestDir(PathBuf);
        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = TestDir(std::env::temp_dir().join(format!(
            "frameassembly_same_file_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        )));
        fs::create_dir_all(&dir.0).unwrap();
        let src = dir.0.join("src.frasm");
        let other = dir.0.join("other.pcap");
        let hardlink = dir.0.join("hardlink.pcap");
        let symlink = dir.0.join("symlink.pcap");
        fs::write(&src, b"host a {}\ncompile {}\n").unwrap();
        fs::write(&other, b"").unwrap();
        fs::hard_link(&src, &hardlink).unwrap();
        std::os::unix::fs::symlink(&src, &symlink).unwrap();

        assert!(paths_refer_to_same_file(&src, &src));
        assert!(paths_refer_to_same_file(&src, &hardlink));
        assert!(paths_refer_to_same_file(&src, &symlink));
        assert!(!paths_refer_to_same_file(&src, &other));
        assert!(!paths_refer_to_same_file(&src, &dir.0.join("missing.pcap")));
        assert!(!paths_refer_to_same_file(
            Path::new("/dev/null"),
            Path::new("/dev/null")
        ));
    }
}

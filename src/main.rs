//! Command-line entry point for the FrameAssembly network packet compiler.
//!
//! Compiling `.frasm` code to `.pcap` / `.pcapng` is the default root command, paired with three
//! action subcommands (`show`, `reverse`, `update`) and built-in `clap` `-h`/`--help` and
//! `-V`/`--version` flags:
//! - `frameassembly <INPUT.frasm> [OUTPUT.pcap] [-o|--output <FILE>]`
//! - `frameassembly show <INPUT>`
//! - `frameassembly reverse [-c|--confidential] <INPUT.pcap> [OUTPUT.frasm] [-o|--output <FILE>]`
//! - `frameassembly update`

mod updater;

use clap::builder::PathBufValueParser;
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, ArgAction, Command, ValueHint};
use frameassembly::backend::{CompiledFrame, compile_program_with_metadata};
use frameassembly::inspect::format_packet_ladder_with_linktypes;
use frameassembly::parser::parse_program;
use frameassembly::pcap::write_capture_file_with_linktypes;
use frameassembly::reverse::confidential::{
    ConfidentialInventory, ConfidentialOptions, apply_confidential_redaction,
    scan_confidential_inventory,
};
use frameassembly::reverse::{read_capture_bytes_for_show, reverse_pcap_file};
use miette::{IntoDiagnostic, NamedSource, Result};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// Maximum `.frasm` source file size read by the CLI (`64 MiB`).
const MAX_CLI_FRASM_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum `.frasm` or capture file size read by `frameassembly show` (`256 MiB`).
const MAX_CLI_SHOW_BYTES: u64 = 256 * 1024 * 1024;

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

/// Counts reversed packet statements inside `frasm` that carry an opaque `hexpayload "..."` modifier.
fn count_hexpayload_frames(frasm: &str) -> usize {
    frasm
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//") && line.contains(" hexpayload \""))
        .count()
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

/// Constructs the `clap::Command` definition for the `frameassembly` CLI.
fn build_cli() -> Command {
    Command::new("frameassembly")
        .version(env!("CARGO_PKG_VERSION"))
        .propagate_version(true)
        .disable_help_subcommand(true)
        .about("Compile .frasm network traffic code to .pcap/.pcapng and reverse captures back to .frasm")
        .after_help(
            "Examples:\n  frameassembly demo.frasm\n  frameassembly show demo.frasm\n  frameassembly reverse capture.pcap\n\nLearn & docs: https://frameassembly-lang.dev/learn\nFeedback & protocol requests: https://github.com/SteveWinschel/FrameAssembly/issues",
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
                ),
        )
        .subcommand(Command::new("update").about("Update frameassembly to the newest release"))
}

/// Runs the `frameassembly reverse` subcommand.
fn run_reverse(subcommand_matches: &mut clap::ArgMatches) -> Result<()> {
    let input_path = subcommand_matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .pcap / .pcapng file"))?;
    let flag_output = subcommand_matches.remove_one::<PathBuf>("output_flag");
    let positional_output = subcommand_matches.remove_one::<PathBuf>("output");
    let out_file = flag_output
        .or(positional_output)
        .unwrap_or_else(|| derive_default_output_path(&input_path, "frasm"));
    let confidential_mode = subcommand_matches.get_flag("confidential");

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

    let reverse_output = reverse_pcap_file(&input_path)
        .map_err(|reverse_error| miette::miette!("reverse error: {reverse_error}"))?;
    for warning in &reverse_output.warnings {
        eprintln!("Warning: {}", sanitize_terminal_text(warning));
    }

    let frasm_output = if confidential_mode {
        let inventory = scan_confidential_inventory(&reverse_output.frasm)
            .map_err(|scan_error| miette::miette!("confidential scan error: {scan_error}"))?;
        if !inventory.has_any() {
            eprintln!(
                "Note: 0 confidential address, identity, credential, or payload items detected."
            );
            reverse_output.frasm
        } else {
            let key = generate_os_random_key()?;
            let mut stdin_reader = io::stdin().lock();
            let mut stderr_writer = io::stderr().lock();
            let options = prompt_confidential_options(
                &inventory,
                key,
                &mut stdin_reader,
                &mut stderr_writer,
            )?;
            drop(stderr_writer);
            drop(stdin_reader);
            apply_confidential_redaction(&reverse_output.frasm, &options).map_err(
                |redact_error| miette::miette!("confidential redaction error: {redact_error}"),
            )?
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
    fs::write(&out_file, &frasm_output).into_diagnostic()?;
    write_stdout_text(&format!(
        "Wrote {} ({} host(s), {} packet(s) reversed from {})\n",
        sanitize_terminal_text(&out_file.display().to_string()),
        reverse_output.host_count,
        reverse_output.packet_count,
        sanitize_terminal_text(&input_path.display().to_string()),
    ))
}

/// Runs the `frameassembly show` subcommand.
fn run_show(subcommand_matches: &mut clap::ArgMatches) -> Result<()> {
    let file_path = subcommand_matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .frasm or capture file"))?;
    let raw_bytes = read_bounded_file(&file_path, MAX_CLI_SHOW_BYTES)?;
    if is_capture_extension(&file_path) || is_capture_magic(&raw_bytes) {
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
        let ladder = sanitize_terminal_text(&format_packet_ladder_with_linktypes(&frames, &[]));
        return write_stdout_text(&ladder);
    }

    let file_display = file_path.display().to_string();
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
    write_stdout_text(&ladder)
}

/// Runs the default root compile command (`frameassembly <INPUT.frasm> [OUTPUT.pcap] [-o <FILE>]`).
fn run_compile(matches: &mut clap::ArgMatches) -> Result<()> {
    let file_path = matches
        .remove_one::<PathBuf>("input")
        .ok_or_else(|| miette::miette!("Missing input .frasm file"))?;
    let flag_output = matches.remove_one::<PathBuf>("output_flag");
    let positional_output = matches.remove_one::<PathBuf>("output");
    let output_pcap = flag_output
        .or(positional_output)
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

    let file_display = file_path.display().to_string();
    let raw_bytes = read_bounded_file(&file_path, MAX_CLI_FRASM_BYTES)?;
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

    let output_pcap_str = output_pcap.to_string_lossy();
    let format_label = if output_pcap
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pcap"))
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
    let parsed_banner = if program.flows.is_empty() {
        format!("Successfully parsed {} hosts", program.hosts.len())
    } else {
        format!(
            "Successfully parsed {} hosts, {} flows",
            program.hosts.len(),
            program.flows.len(),
        )
    };
    let safe_output = sanitize_terminal_text(&output_pcap_str);
    write_stdout_text(&format!(
        "{parsed_banner}\nWrote {safe_output} ({packet_count} packet(s), {format_label})\n"
    ))
}

/// Parses and dispatches `raw_args` through `clap`.
fn run_cli(raw_args: Vec<OsString>) -> Result<()> {
    let mut matches = build_cli().get_matches_from(raw_args);
    match matches.remove_subcommand() {
        Some((name, mut sub_matches)) => match name.as_str() {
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

/// Unit tests for the lean file-based CLI contract and interactive prompt helpers.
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

    /// Verifies root compile, the 3 action subcommands (`show`, `reverse`, `update`), built-in
    /// `-h`/`--help` and `-V`/`--version`, disabled `help`/`version` subcommands, and
    /// `conflicts_with("output")`.
    #[test]
    fn test_cli_structure_and_flags() {
        let command = build_cli();
        assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
        let mut help_cmd = build_cli();
        let help_text = help_cmd.render_help().to_string();
        for expected in [
            "<INPUT.frasm>",
            "[OUTPUT.pcap]",
            "show",
            "reverse",
            "update",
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
        ] {
            let err = build_cli()
                .try_get_matches_from(conflict_argv.iter().copied())
                .expect_err("positional output and -o/--output must conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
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
}

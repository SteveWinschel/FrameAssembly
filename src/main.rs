//! Command-line interface entry point for the FrameAssembly network packet compiler.
//!
//! Compiling `.frasm` network traffic code to `.pcap` / `.pcapng` is the default root command,
//! paired with five subcommands across **206 native Layer 2 through Layer 7 protocols**:
//! - `frameassembly <input.frasm|-> [output.pcap|-]` validates `.frasm` code (or `stdin`) and
//!   writes a nanosecond-precision `.pcap` / `PCAPNG` capture file (or streams `PCAPNG` to `stdout`).
//! - `frameassembly show <input.frasm|capture.pcap|capture.pcapng|->` displays a relative-timestamp
//!   packet ladder table to standard output without writing a capture file to disk.
//! - `frameassembly reverse <input.pcap|-> [output.frasm|-]` reverses a `.pcap` or `.pcapng`
//!   capture stream into `.frasm` code (defaulting to `<input_stem>.frasm`, or `stdout` for `-`).
//! - `frameassembly update` checks for a newer release and updates the installed binary.
//! - `frameassembly version` prints the active `frameassembly` binary version.
//! - `frameassembly help [subcommand]` displays command usage and subcommand reference text.

mod updater;

use clap::builder::PathBufValueParser;
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, ArgAction, Command, ValueHint};
use frameassembly::backend::{CompiledFrame, compile_program_with_metadata};
use frameassembly::inspect::format_packet_ladder;
use frameassembly::parser::parse_program;
use frameassembly::pcap::{serialize_pcapng_with_metadata, write_capture_file_with_metadata};
use frameassembly::reverse::{
    read_capture_bytes_for_show, reverse_pcap_file, reverse_pcap_reader,
};
use miette::{IntoDiagnostic, NamedSource, Result};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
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

/// Reads at most `max_bytes` from `reader`, returning an error if the stream exceeds `max_bytes`.
fn read_bounded_stream<R: io::Read>(reader: R, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .into_diagnostic()?;
    if (buf.len() as u64) > max_bytes {
        return Err(miette::miette!(
            "Input '{label}' exceeds maximum supported size of {max_bytes} bytes"
        ));
    }
    Ok(buf)
}

/// Reads at most `max_bytes` from `stdin` (when `is_stdin` is `true`) or from `path` on disk.
fn read_bounded_input(path: &Path, is_stdin: bool, max_bytes: u64) -> Result<Vec<u8>> {
    if is_stdin {
        read_bounded_stream(io::stdin().lock(), max_bytes, "<stdin>")
    } else {
        let label = path.display().to_string();
        let file = File::open(path).into_diagnostic()?;
        read_bounded_stream(file, max_bytes, &label)
    }
}

/// Writes `bytes` to `stdout` and flushes, returning `Ok(false)` on `BrokenPipe` so piped Unix
/// invocations (`frameassembly show ... | head`) exit `0` cleanly instead of aborting.
fn write_stdout_checked(bytes: &[u8]) -> Result<bool> {
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(false);
        }
        return Err(err).into_diagnostic();
    }
    Ok(true)
}

/// Writes a single newline-terminated line to `stdout`, returning `Ok(false)` on `BrokenPipe`.
fn println_stdout_checked(line: &str) -> Result<bool> {
    let mut buf = String::with_capacity(line.len() + 1);
    buf.push_str(line);
    buf.push('\n');
    write_stdout_checked(buf.as_bytes())
}

/// Strips untrusted C0/C1 control characters (preserving `\n` and `\t`) to prevent ANSI escape injection.
fn sanitize_terminal_text(text: &str) -> String {
    text.chars()
        .filter(|&ch| ch == '\n' || ch == '\t' || !ch.is_control())
        .collect()
}

/// Counts reversed packet statements inside `frasm` that carry an opaque `hexpayload "..."` modifier.
fn count_hexpayload_frames(frasm: &str) -> usize {
    frasm
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//") && line.contains(" hexpayload \""))
        .count()
}

/// Returns `true` when `a` and `b` refer to the same path or existing underlying filesystem entry.
fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(ca), Ok(cb)) if ca == cb)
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
    let mut pids = [0u32; 2];
    // SAFETY: `pids` points to a valid stack-allocated array of 2 `u32` values matching `dw_process_count = 2`.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 2) };
    count == 1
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
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(default_ext));
    if has_same_ext {
        let mut os = input.as_os_str().to_os_string();
        os.push(".");
        os.push(default_ext);
        PathBuf::from(os)
    } else {
        let candidate = input.with_extension(default_ext);
        if candidate == input {
            let mut os = input.as_os_str().to_os_string();
            os.push(".");
            os.push(default_ext);
            PathBuf::from(os)
        } else {
            candidate
        }
    }
}

/// Guards root compilation against passing a bare `.pcap`/`.pcapng` capture or overwriting a
/// `.frasm` source file as the positional output path.
fn check_cli_safety_guards<I, T>(args: I) -> std::result::Result<(), String>
where
    I: IntoIterator<Item = T>,
    T: AsRef<OsStr>,
{
    let mut positional: Vec<String> = Vec::new();
    let mut after_double_dash = false;
    for arg in args.into_iter().skip(1) {
        let s = arg.as_ref().to_string_lossy();
        if !after_double_dash && s == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && s != "-" && s.starts_with('-') {
            return Ok(());
        }
        positional.push(s.into_owned());
    }
    let Some(arg1) = positional.first() else {
        return Ok(());
    };
    if after_double_dash || !SUBCOMMANDS.contains(&arg1.as_str()) {
        if arg1.to_ascii_lowercase().ends_with(".pcap")
            || arg1.to_ascii_lowercase().ends_with(".pcapng")
        {
            return Err(format!(
                "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse {arg1}"
            ));
        }
        if let Some(arg2) = positional.get(1)
            && arg2.to_ascii_lowercase().ends_with(".frasm")
        {
            return Err(format!(
                "Refusing to write binary PCAP output to source file '{arg2}'; specify a '.pcap' or '.pcapng' output path instead:\n  frameassembly {arg1} [out.pcap]"
            ));
        }
    }
    Ok(())
}

/// Constructs the `clap::Command` definition for the `frameassembly` CLI.
fn build_cli() -> Command {
    Command::new("frameassembly")
        .version(env!("CARGO_PKG_VERSION"))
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
                .hide(true),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .hide(true),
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
        .subcommand(
            Command::new("show")
                .about("Validate a .frasm file or inspect a .pcap/.pcapng capture (or '-' for stdin) without writing a file")
                .disable_help_flag(true)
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
                ),
        )
        .subcommand(
            Command::new("update")
                .about("Update frameassembly to the newest release")
                .disable_help_flag(true),
        )
        .subcommand(
            Command::new("version")
                .about("Print the FrameAssembly version")
                .disable_help_flag(true),
        )
}

/// Executes the parsed CLI invocation for `raw_args`.
fn run_cli(raw_args: Vec<OsString>) -> Result<()> {
    if let Err(hint) = check_cli_safety_guards(&raw_args) {
        return Err(miette::miette!("{hint}"));
    }

    let mut matches = match build_cli().try_get_matches_from(raw_args) {
        Ok(m) => m,
        Err(err) => {
            #[cfg(windows)]
            if is_standalone_windows_console() {
                let _ = err.print();
                pause_windows_console();
                std::process::exit(err.exit_code());
            }
            err.exit();
        }
    };
    match matches.remove_subcommand() {
        Some((sub_name, mut sub_matches)) => match sub_name.as_str() {
            "update" => updater::run_update(),
            "version" => {
                let _ = println_stdout_checked(&format!(
                    "frameassembly {}",
                    env!("CARGO_PKG_VERSION")
                ))?;
                Ok(())
            }
            "reverse" => {
                let input_path = sub_matches
                    .remove_one::<PathBuf>("input")
                    .ok_or_else(|| miette::miette!("Missing input .pcap / .pcapng file"))?;
                let input_is_stdin = input_path == Path::new("-");
                let output_path = sub_matches.remove_one::<PathBuf>("output");
                let output_is_stdout = match &output_path {
                    Some(p) => p == Path::new("-"),
                    None => input_is_stdin,
                };
                let resolved_out_file = if output_is_stdout {
                    None
                } else {
                    let candidate = output_path
                        .unwrap_or_else(|| derive_default_output_path(&input_path, "frasm"));
                    if candidate
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| {
                            e.eq_ignore_ascii_case("pcap") || e.eq_ignore_ascii_case("pcapng")
                        })
                    {
                        return Err(miette::miette!(
                            "Refusing to write .frasm source code to capture path '{}'; specify a '.frasm' output path instead",
                            candidate.display()
                        ));
                    }
                    if !input_is_stdin && paths_refer_to_same_file(&input_path, &candidate) {
                        return Err(miette::miette!(
                            "Refusing to overwrite input capture '{}' in place; specify a distinct '.frasm' output path",
                            input_path.display()
                        ));
                    }
                    Some(candidate)
                };

                let res = if input_is_stdin {
                    let stdin = io::stdin();
                    reverse_pcap_reader(stdin.lock())
                        .map_err(|e| miette::miette!("reverse error: {}", e))?
                } else {
                    reverse_pcap_file(&input_path)
                        .map_err(|e| miette::miette!("reverse error: {}", e))?
                };
                for warning in &res.warnings {
                    eprintln!("Warning: {}", sanitize_terminal_text(warning));
                }
                let hex_frames = count_hexpayload_frames(&res.fasm);
                if hex_frames > 0 {
                    eprintln!(
                        "Note: {hex_frames} reversed packet(s) contain raw 'hexpayload' bytes — inspect hex payloads if redacting confidential data."
                    );
                }
                if let Some(out_file) = resolved_out_file {
                    fs::write(&out_file, &res.fasm).into_diagnostic()?;
                    let _ = println_stdout_checked(&format!(
                        "Wrote {} ({} host(s), {} packet(s) reversed from {})",
                        out_file.display(),
                        res.host_count,
                        res.packet_count,
                        input_path.display(),
                    ))?;
                } else if write_stdout_checked(res.fasm.as_bytes())? {
                    eprintln!(
                        "Wrote <stdout> ({} host(s), {} packet(s) reversed from {})",
                        res.host_count,
                        res.packet_count,
                        if input_is_stdin {
                            String::from("<stdin>")
                        } else {
                            input_path.display().to_string()
                        }
                    );
                }
                Ok(())
            }
            "show" => {
                let file_path = sub_matches
                    .remove_one::<PathBuf>("input")
                    .ok_or_else(|| miette::miette!("Missing input .frasm or capture file"))?;
                let is_stdin = file_path == Path::new("-");
                let raw_bytes = read_bounded_input(&file_path, is_stdin, MAX_CLI_SHOW_BYTES)?;
                let ext_is_capture = !is_stdin
                    && file_path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| {
                            e.eq_ignore_ascii_case("pcap") || e.eq_ignore_ascii_case("pcapng")
                        });
                if ext_is_capture || is_capture_magic(&raw_bytes) {
                    let (pkts, warnings) = read_capture_bytes_for_show(&raw_bytes)
                        .map_err(|e| miette::miette!("show error: {}", e))?;
                    for warning in &warnings {
                        eprintln!("Warning: {}", sanitize_terminal_text(warning));
                    }
                    if pkts.is_empty() {
                        eprintln!("Warning: capture contains 0 frames.");
                    }
                    let frames: Vec<(Vec<u8>, u64)> = pkts
                        .into_iter()
                        .map(|p| (p.raw_eth_frame, p.timestamp_ns))
                        .collect();
                    let ladder = sanitize_terminal_text(&format_packet_ladder(&frames, &[]));
                    let _ = write_stdout_checked(ladder.as_bytes())?;
                    return Ok(());
                }

                let file_display = if is_stdin {
                    String::from("<stdin>")
                } else {
                    file_path.display().to_string()
                };
                if (raw_bytes.len() as u64) > MAX_CLI_FRASM_BYTES {
                    return Err(miette::miette!(
                        "Input '{file_display}' exceeds maximum supported .frasm size of {MAX_CLI_FRASM_BYTES} bytes"
                    ));
                }
                let code = String::from_utf8(raw_bytes).into_diagnostic()?;
                let program = parse_program(&code).map_err(|e| {
                    miette::Report::new(e)
                        .with_source_code(NamedSource::new(file_display, code.clone()))
                })?;
                let ast_protocols = program.emitted_protocols();
                let (compiled, _) = compile_program_with_metadata(&program)
                    .map_err(|e| miette::miette!("compile error: {}", e))?;
                let frames: Vec<(Vec<u8>, u64)> = compiled
                    .into_iter()
                    .map(|f| (f.data, f.timestamp_ns))
                    .collect();
                if frames.is_empty() {
                    eprintln!(
                        "Warning: 0 packets emitted — check that 'compile {{ ... }}' invokes a flow or packet statement."
                    );
                }
                let ladder = sanitize_terminal_text(&format_packet_ladder(&frames, &ast_protocols));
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
            let output_pcap = matches.remove_one::<PathBuf>("output").unwrap_or_else(|| {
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
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("frasm"))
            {
                return Err(miette::miette!(
                    "Refusing to write binary PCAP output to source file '{}'; specify a '.pcap' or '.pcapng' output path instead",
                    output_pcap.display()
                ));
            }
            if !input_is_stdin
                && !output_is_stdout
                && paths_refer_to_same_file(&file_path, &output_pcap)
            {
                return Err(miette::miette!(
                    "Refusing to overwrite input file '{}' in place; specify a distinct '.pcap' or '.pcapng' output path",
                    file_path.display()
                ));
            }

            let file_display = if input_is_stdin {
                String::from("<stdin>")
            } else {
                file_path.display().to_string()
            };
            let raw_bytes = read_bounded_input(&file_path, input_is_stdin, MAX_CLI_FRASM_BYTES)?;
            if is_capture_magic(&raw_bytes) {
                return Err(miette::miette!(
                    "Direct capture invocation is not supported for binary capture '{file_display}'; use 'frameassembly reverse {file_display}' or 'frameassembly show {file_display}' instead"
                ));
            }
            let code = String::from_utf8(raw_bytes).into_diagnostic()?;
            let program = parse_program(&code).map_err(|e| {
                miette::Report::new(e)
                    .with_source_code(NamedSource::new(file_display, code.clone()))
            })?;
            let (compiled, hosts) = compile_program_with_metadata(&program)
                .map_err(|e| miette::miette!("compile error: {}", e))?;
            let packet_count = compiled.len();
            let raw_meta: Vec<(Vec<u8>, u64, Option<String>)> = compiled
                .into_iter()
                .map(|f: CompiledFrame| (f.data, f.timestamp_ns, f.comment))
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
                let bytes = serialize_pcapng_with_metadata(&raw_meta, &hosts)
                    .map_err(|e| miette::miette!("compile error: {}", e))?;
                eprintln!("{parsed_banner}");
                if packet_count == 0 {
                    eprintln!("Warning: 0 packets emitted — capture contains header only.");
                }
                if write_stdout_checked(&bytes)? {
                    eprintln!("Wrote <stdout> ({packet_count} packet(s), pcapng)");
                }
            } else {
                let output_pcap_str = output_pcap.to_string_lossy();
                let fmt_label = if output_pcap_str.len() >= 5
                    && output_pcap_str.as_bytes()[output_pcap_str.len() - 5..]
                        .eq_ignore_ascii_case(b".pcap")
                {
                    "classic pcap"
                } else {
                    "pcapng"
                };
                write_capture_file_with_metadata(&raw_meta, &hosts, &output_pcap_str)
                    .map_err(|e| miette::miette!("compile error: {}", e))?;
                if packet_count == 0 {
                    eprintln!("Warning: 0 packets emitted — capture contains header only.");
                }
                if println_stdout_checked(&parsed_banner)? {
                    let _ = println_stdout_checked(&format!(
                        "Wrote {output_pcap_str} ({packet_count} packet(s), {fmt_label})"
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
            let arg1 = raw_args[1].to_string_lossy().to_ascii_lowercase();
            if arg1.ends_with(".pcap") || arg1.ends_with(".pcapng") {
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
            Err(err) => {
                eprintln!("{err:?}");
                pause_windows_console();
                std::process::exit(1);
            }
        }
    }
    let _ = is_standalone_windows_console();
    run_cli(raw_args)
}

/// Unit tests for default root compilation and five subcommands (`show`, `reverse`, `update`,
/// `version`, `help`), hidden script compatibility flags, CLI safety guards, and packet ladder
/// formatting.
#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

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
    /// `reverse`, `update`, `version`, `help`) parse positional arguments cleanly and hide
    /// `-h`/`--help` and `-V`/`--version` from rendered help text while keeping `--help` and
    /// `--version` functional for scripts.
    #[test]
    fn test_cli_default_compile_four_subcommands_and_hidden_flags() {
        let mut cmd = build_cli();
        assert_eq!(cmd.get_version(), Some(env!("CARGO_PKG_VERSION")));
        let help_text = cmd.render_help().to_string();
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
        for sub in SUBCOMMANDS {
            assert!(
                help_text.contains(sub),
                "root help text should list subcommand '{sub}':\n{help_text}"
            );
        }
        for hidden in ["--help", "--version", "-o", "--output", "DSL", ".fasm"] {
            assert!(
                !help_text.contains(hidden),
                "root help text must not expose '{hidden}':\n{help_text}"
            );
        }
        assert!(help_text.contains("https://frameassembly-lang.dev/learn"));
        assert!(help_text.contains("https://github.com/SteveWinschel/FrameAssembly/issues"));

        for sub_name in ["show", "reverse", "update", "version"] {
            let sub_help = cmd
                .find_subcommand_mut(sub_name)
                .expect("subcommand exists")
                .render_help()
                .to_string();
            assert!(
                !sub_help.contains("--help") && !sub_help.contains("--output"),
                "subcommand '{sub_name}' help must hide --help and omit --output:\n{sub_help}"
            );
        }

        // Silent compatibility for shell/CI scripts invoking --help or --version
        let help_err = build_cli()
            .try_get_matches_from(["frameassembly", "--help"])
            .expect_err("--help exits via DisplayHelp");
        assert_eq!(help_err.kind(), ErrorKind::DisplayHelp);

        let ver_err = build_cli()
            .try_get_matches_from(["frameassembly", "--version"])
            .expect_err("--version exits via DisplayVersion");
        assert_eq!(ver_err.kind(), ErrorKind::DisplayVersion);

        let no_args_err = build_cli()
            .try_get_matches_from(["frameassembly"])
            .expect_err("zero args should render help");
        assert_eq!(
            no_args_err.kind(),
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

        let root_explicit = build_cli()
            .try_get_matches_from(["frameassembly", "demo.frasm", "custom.pcap"])
            .expect("default root compile with 2 positional args should parse");
        assert!(root_explicit.subcommand_name().is_none());
        assert_eq!(
            root_explicit.get_one::<PathBuf>("input"),
            Some(&PathBuf::from("demo.frasm"))
        );
        assert_eq!(
            root_explicit.get_one::<PathBuf>("output"),
            Some(&PathBuf::from("custom.pcap"))
        );

        let show_matches = build_cli()
            .try_get_matches_from(["frameassembly", "show", "demo.frasm"])
            .expect("show subcommand should parse");
        assert_eq!(
            show_matches
                .subcommand_matches("show")
                .and_then(|m| m.get_one::<PathBuf>("input")),
            Some(&PathBuf::from("demo.frasm"))
        );

        let rev_matches = build_cli()
            .try_get_matches_from([
                "frameassembly",
                "reverse",
                "traces/cap.pcapng",
                "traces/cap.frasm",
            ])
            .expect("reverse subcommand should parse");
        let rev_sub = rev_matches
            .subcommand_matches("reverse")
            .expect("reverse matched");
        assert_eq!(
            rev_sub.get_one::<PathBuf>("input"),
            Some(&PathBuf::from("traces/cap.pcapng"))
        );
        assert_eq!(
            rev_sub.get_one::<PathBuf>("output"),
            Some(&PathBuf::from("traces/cap.frasm"))
        );

        let upd_sub = build_cli()
            .try_get_matches_from(["frameassembly", "update"])
            .expect("update subcommand should parse");
        assert!(upd_sub.subcommand_matches("update").is_some());

        let ver_sub = build_cli()
            .try_get_matches_from(["frameassembly", "version"])
            .expect("version subcommand should parse");
        assert!(ver_sub.subcommand_matches("version").is_some());
    }

    /// Verifies that CLI safety guards reject bare `.pcap`/`.pcapng` root invocations and `.frasm`
    /// output paths while permitting valid root and subcommand invocations, and verifies `clap`
    /// rejects unknown flags (`-o`, `--output`, `--show`, `--reverse`) naturally.
    #[test]
    fn test_cli_safety_guards_and_clap_flag_rejection() {
        let bare_pcap = check_cli_safety_guards(["frameassembly", "trace.pcap"])
            .expect_err("bare .pcap should trigger reverse hint");
        assert_eq!(
            bare_pcap,
            "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse trace.pcap"
        );

        let bare_pcapng = check_cli_safety_guards(["frameassembly", "trace.pcapng"])
            .expect_err("bare .pcapng should trigger reverse hint");
        assert_eq!(
            bare_pcapng,
            "Direct capture invocation is not supported; use the 'reverse' subcommand instead:\n  frameassembly reverse trace.pcapng"
        );

        let frasm_as_output = check_cli_safety_guards(["frameassembly", "a.frasm", "b.frasm"])
            .expect_err(".frasm second positional arg should be rejected to protect source file");
        assert_eq!(
            frasm_as_output,
            "Refusing to write binary PCAP output to source file 'b.frasm'; specify a '.pcap' or '.pcapng' output path instead:\n  frameassembly a.frasm [out.pcap]"
        );

        let stdin_bad_out = check_cli_safety_guards(["frameassembly", "-", "b.frasm"])
            .expect_err("- input with .frasm output should be rejected");
        assert!(stdin_bad_out.contains("b.frasm"));

        for flag_invocation in [
            ["frameassembly", "demo.frasm", "-o", "a.pcap"].as_slice(),
            ["frameassembly", "reverse", "a.pcap", "--output=a.frasm"].as_slice(),
            ["frameassembly", "--show", "demo.frasm"].as_slice(),
            ["frameassembly", "--reverse", "trace.pcap"].as_slice(),
        ] {
            assert!(check_cli_safety_guards(flag_invocation.iter().copied()).is_ok());
            let err = build_cli()
                .try_get_matches_from(flag_invocation.iter().copied())
                .expect_err("clap should reject unknown flag");
            assert_eq!(err.kind(), ErrorKind::UnknownArgument);
        }

        assert!(check_cli_safety_guards(["frameassembly", "demo.frasm"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "demo.frasm", "out.pcap"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "reverse", "a.pcap", "a.frasm"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "--version"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "-", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "show", "-"]).is_ok());
        assert!(check_cli_safety_guards(["frameassembly", "reverse", "-", "-"]).is_ok());
    }

    /// Verifies packet ladder rendering and binary capture `show` ladder inspection.
    #[test]
    fn test_packet_ladder_strict_lowercase_frasm() {
        let sample = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\nflow f(c, s) {\n    c -> s tcp srcport 50000 dstport 443 syn wait 5ms\n    c <- s tcp syn ack wait 5ms\n}\ncompile { f(a, b) }";
        let program = parse_program(sample).expect("sample should parse");
        let (compiled, _) = compile_program_with_metadata(&program).expect("sample should compile");
        let frames: Vec<(Vec<u8>, u64)> = compiled
            .into_iter()
            .map(|f| (f.data, f.timestamp_ns))
            .collect();
        let ladder = format_packet_ladder(&frames, &program.emitted_protocols());
        assert!(ladder.contains("Source -> Destination"));
        assert!(ladder.contains("Protocol"));
        assert!(ladder.contains("TCP"));
        assert!(ladder.contains("0.000"));
        assert!(ladder.contains("5.000"));

        let pcapng = frameassembly::pcap::serialize_pcapng(&frames).expect("serialize pcapng");
        let (show_pkts, warnings) =
            read_capture_bytes_for_show(&pcapng).expect("show capture decode");
        assert!(warnings.is_empty());
        assert_eq!(show_pkts.len(), 2);
        let raw_frames: Vec<(Vec<u8>, u64)> = show_pkts
            .into_iter()
            .map(|p| (p.raw_eth_frame, p.timestamp_ns))
            .collect();
        let cap_ladder = format_packet_ladder(&raw_frames, &[]);
        assert!(cap_ladder.contains("10.0.0.1 -> 10.0.0.2"));
    }

    /// Verifies terminal C0/C1 control-character sanitization, `hexpayload` frame counting, and bounded stream reads.
    #[test]
    fn test_sanitize_terminal_hexpayload_count_and_bounded_stream() {
        assert_eq!(
            sanitize_terminal_text("bad\x1b[31m\x07\u{009b}text\nok\tcol"),
            "bad[31mtext\nok\tcol"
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
}

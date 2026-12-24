//! End-to-end subprocess CLI integration suite for `frameassembly` (`CARGO_BIN_EXE_frameassembly`),
//! stdio `-` streaming, `update` hermetic self-replacement, four-shell Tab completions, and the
//! cross-platform bootstrap installers (`install.sh` and `install.ps1`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "end-to-end CLI test assertions"
)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical five top-level CLI subcommands exposed by FrameAssembly.
const EXPECTED_SUBCOMMANDS: [&str; 5] = ["show", "reverse", "update", "version", "help"];

/// Monotonic atomic counter ensuring unique temporary file and directory names across test threads.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard created under `std::env::temp_dir()`, removed recursively on drop.
struct TempDir {
    /// Absolute path to the isolated temporary directory.
    path: PathBuf,
}

impl TempDir {
    /// Creates a new uniquely named directory under `std::env::temp_dir()`.
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("frasm_cli_e2e_{}_{}_{}", prefix, std::process::id(), id);
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).expect("failed to create temporary test directory");
        Self { path }
    }

    /// Joins a relative child path onto this temporary directory.
    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    /// Borrows the temporary directory root [`Path`].
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII temporary file path guard created under `std::env::temp_dir()`, removed on drop.
struct TempPath {
    /// Absolute path to the guarded temporary file.
    path: PathBuf,
}

impl TempPath {
    /// Allocates a unique temporary file path in `std::env::temp_dir()` without creating the file.
    fn new(prefix: &str, ext: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = format!(
            "frasm_cli_e2e_{}_{}_{}_{}.{}",
            prefix,
            std::process::id(),
            id,
            nanos,
            ext
        );
        Self {
            path: std::env::temp_dir().join(file_name),
        }
    }

    /// Borrows the guarded file [`Path`].
    fn as_path(&self) -> &Path {
        &self.path
    }

    /// Returns the guarded path as a UTF-8 `&str`.
    fn as_str(&self) -> &str {
        self.path
            .to_str()
            .expect("temporary test path must be UTF-8")
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Returns the compiled `frameassembly` binary path injected by Cargo (`CARGO_BIN_EXE_frameassembly`).
fn cli_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_frameassembly"))
}

/// Returns the workspace root directory injected by Cargo (`CARGO_MANIFEST_DIR`).
fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Invokes the compiled `frameassembly` CLI with deterministic non-colored output settings.
fn run_frameassembly(args: &[&str]) -> Output {
    Command::new(cli_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("CARGO_TERM_COLOR")
        .output()
        .expect("failed to execute frameassembly CLI binary")
}

/// Executes the compiled `frameassembly` CLI with raw bytes piped to `stdin`.
fn run_cli_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(cli_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("CARGO_TERM_COLOR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn frameassembly CLI");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .expect("write stdin payload to frameassembly CLI");
    }
    child
        .wait_with_output()
        .expect("wait for frameassembly CLI output")
}

// ============================================================================
// 1. Root Compilation, Subcommands, Stdio Streaming & Legacy Safety Guards
// ============================================================================

/// Verifies `frameassembly <example.frasm>` (default `<example>.pcap`), positional `.pcap` /
/// `.pcapng` outputs, the 5 subcommands (`show`, `reverse`, `update`, `help`, `version`), visible
/// `-h`/`--help` and `-V`/`--version`, standard `clap` flag rejections, and safety guards on bare
/// `.pcap` inputs and `.frasm` passed as output path.
#[test]
fn test_cli_default_compile_subcommands_visible_flags_and_safety_guards() {
    let temp = TempDir::new("cli_forward");
    let frasm_path = temp.join("example.frasm");
    let default_pcap_path = temp.join("example.pcap");

    let sample_frasm = "\
host client { ip 10.0.0.1 mac 00:11:22:33:44:01 }
host server { ip 10.0.0.2 mac 00:11:22:33:44:02 }
compile {
    client -> server icmp echorequest id 10 seq 1 wait 5ms
    client <- server icmp echoreply id 10 seq 1 wait 5ms
}
";
    fs::write(&frasm_path, sample_frasm).expect("write example.frasm");

    // 1. Default root compile: `frameassembly <example.frasm>` -> `<example>.pcap`
    let output = Command::new(cli_bin())
        .arg(&frasm_path)
        .output()
        .expect("run frameassembly default output");
    assert!(
        output.status.success(),
        "Default CLI compilation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(default_pcap_path.exists());
    let default_stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        default_stdout.contains("Wrote ") && default_stdout.contains("classic pcap)"),
        "CLI stdout must report Wrote <file> (... classic pcap), got: {default_stdout}"
    );
    let pcap_bytes = fs::read(&default_pcap_path).expect("read generated example.pcap");
    assert!(pcap_bytes.len() > 24);
    assert!(
        pcap_bytes[0..4] == [0xd4, 0xc3, 0xb2, 0xa1]
            || pcap_bytes[0..4] == [0xa1, 0xb2, 0xc3, 0xd4],
        "Default .pcap output must start with classic libpcap magic, got: {:02x?}",
        &pcap_bytes[0..4]
    );

    // 2. Explicit positional output: `.pcap` and `.pcapng`
    let other_frasm_path = temp.join("other.frasm");
    let other_default_pcap = temp.join("other.pcap");
    let custom_pcap_path = temp.join("custom_out.pcap");
    let custom_pcapng_path = temp.join("custom_out.pcapng");
    fs::write(&other_frasm_path, sample_frasm).expect("write other.frasm");

    let output_custom = Command::new(cli_bin())
        .arg(&other_frasm_path)
        .arg(&custom_pcap_path)
        .output()
        .expect("run frameassembly other.frasm custom_out.pcap");
    assert!(
        output_custom.status.success(),
        "Default CLI custom output failed: {}",
        String::from_utf8_lossy(&output_custom.stderr)
    );
    assert!(custom_pcap_path.exists());
    assert!(!other_default_pcap.exists());
    assert_eq!(
        fs::read(&custom_pcap_path).expect("read custom_out.pcap"),
        pcap_bytes
    );

    let output_pcapng = Command::new(cli_bin())
        .arg(&other_frasm_path)
        .arg(&custom_pcapng_path)
        .output()
        .expect("run frameassembly other.frasm custom_out.pcapng");
    assert!(output_pcapng.status.success());
    assert!(String::from_utf8_lossy(&output_pcapng.stdout).contains("pcapng)"));
    let pcapng_bytes = fs::read(&custom_pcapng_path).expect("read custom_out.pcapng");
    assert_eq!(&pcapng_bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

    // 3. `version` subcommand + visible `-V` and `--version` (root and subcommands)
    let expected_ver = format!("frameassembly {}", env!("CARGO_PKG_VERSION"));
    for ver_args in [
        ["version"].as_slice(),
        ["-V"].as_slice(),
        ["--version"].as_slice(),
        ["reverse", "-V"].as_slice(),
        ["show", "--version"].as_slice(),
        ["update", "-V"].as_slice(),
    ] {
        let ver_out = run_frameassembly(ver_args);
        assert!(
            ver_out.status.success(),
            "version query '{ver_args:?}' failed"
        );
        assert_eq!(
            String::from_utf8_lossy(&ver_out.stdout).trim(),
            expected_ver
        );
    }

    // 4. `help` subcommand + visible `-h` and `--help` (5 subcommands, visible global flags)
    let mut canonical_help: Option<String> = None;
    for help_arg in ["help", "-h", "--help"] {
        let help_out = run_frameassembly(&[help_arg]);
        assert!(help_out.status.success(), "help query '{help_arg}' failed");
        assert!(help_out.stderr.is_empty());
        let help_stdout = String::from_utf8_lossy(&help_out.stdout).into_owned();
        assert!(help_stdout.contains("<INPUT.frasm>") && help_stdout.contains("[OUTPUT.pcap]"));
        for flag in ["-o", "--output", "-h", "--help", "-V", "--version"] {
            assert!(
                help_stdout.contains(flag),
                "help output for '{help_arg}' must visibly list '{flag}':\n{help_stdout}"
            );
        }
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(
                help_stdout.contains(sub),
                "help output for '{help_arg}' missing subcommand '{sub}'"
            );
        }
        for example in [
            "frameassembly demo.frasm",
            "frameassembly show demo.frasm",
            "frameassembly reverse capture.pcap",
        ] {
            assert!(
                help_stdout.contains(example),
                "help output for '{help_arg}' missing example '{example}'"
            );
        }
        if let Some(prev) = &canonical_help {
            assert_eq!(&help_stdout, prev);
        } else {
            canonical_help = Some(help_stdout);
        }
    }

    // Subcommand help visibly lists `-h`/`--help`, `-V`/`--version`, and reverse-specific flags
    for (sub_args, expected_flags) in [
        (
            ["reverse", "--help"].as_slice(),
            [
                "-o",
                "--output",
                "-c",
                "--confidential",
                "-h",
                "--help",
                "-V",
                "--version",
            ]
            .as_slice(),
        ),
        (
            ["show", "-h"].as_slice(),
            ["-h", "--help", "-V", "--version"].as_slice(),
        ),
        (
            ["update", "--help"].as_slice(),
            ["-h", "--help", "-V", "--version"].as_slice(),
        ),
    ] {
        let sub_help = run_frameassembly(sub_args);
        assert!(sub_help.status.success(), "help for {sub_args:?} failed");
        let sub_help_text = String::from_utf8_lossy(&sub_help.stdout);
        for flag in expected_flags {
            assert!(
                sub_help_text.contains(flag),
                "subcommand help {sub_args:?} must visibly list '{flag}':\n{sub_help_text}"
            );
        }
    }

    // 5. Standard clap flag rejections and positional safety guards (bare `.pcap`, `.frasm` output)
    for (flag_args, expected_flag) in [
        (
            ["--show", frasm_path.to_str().unwrap()].as_slice(),
            "--show",
        ),
        (
            ["--reverse", default_pcap_path.to_str().unwrap()].as_slice(),
            "--reverse",
        ),
    ] {
        let rejected = Command::new(cli_bin())
            .args(flag_args)
            .env("NO_COLOR", "1")
            .output()
            .expect("run rejected flag invocation");
        assert_eq!(
            rejected.status.code(),
            Some(2),
            "clap must reject {flag_args:?} with exit code 2"
        );
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            stderr.contains(expected_flag),
            "expected '{expected_flag}' in clap error:\n{stderr}"
        );
    }

    let bare_pcap = Command::new(cli_bin())
        .arg(&default_pcap_path)
        .output()
        .expect("run bare .pcap at arg 1");
    assert!(!bare_pcap.status.success());
    assert!(
        String::from_utf8_lossy(&bare_pcap.stderr).contains("frameassembly reverse"),
        "bare .pcap must suggest 'frameassembly reverse'"
    );
    assert_eq!(
        fs::read(&default_pcap_path).expect("pcap intact"),
        pcap_bytes
    );

    let protected_frasm = temp.join("protected.frasm");
    fs::write(&protected_frasm, sample_frasm).expect("write protected.frasm");
    let frasm_as_output = Command::new(cli_bin())
        .arg(&frasm_path)
        .arg(&protected_frasm)
        .output()
        .expect("run with .frasm passed as OUTPUT.pcap");
    assert!(!frasm_as_output.status.success());
    assert!(
        String::from_utf8_lossy(&frasm_as_output.stderr).contains(".frasm"),
        "passing .frasm as OUTPUT.pcap must warn about .frasm overwrite"
    );
    assert_eq!(
        fs::read_to_string(&protected_frasm).expect("protected.frasm intact"),
        sample_frasm
    );
}

/// Verifies `frameassembly reverse <example.pcap>` (default `<example>.frasm`), positional
/// `<custom.frasm>`, byte-identical recompilation, and `.pcapng` stem replacement.
#[test]
fn test_cli_reverse_default_stem_pcap_and_pcapng_roundtrip() {
    let temp = TempDir::new("cli_reverse");
    let seed_frasm = temp.join("seed.frasm");
    let example_pcap = temp.join("example.pcap");
    let expected_example_frasm = temp.join("example.frasm");
    let custom_reversed_frasm = temp.join("custom_rev.frasm");
    let recompiled_pcap = temp.join("recompiled.pcap");

    let frasm_code = "\
host h1 { ip 192.168.1.10 mac 00:1c:73:11:22:01 }
host h2 { ip 192.168.1.20 mac 00:1c:73:11:22:02 }
compile {
    h1 -> h2 dns query txid 0x2a3b qname \"example.org\" qtype \"a\" wait 10ms
    h1 <- h2 dns response txid 0x2a3b qname \"example.org\" qtype \"a\" rdata \"93.184.216.34\" wait 5ms
}
";
    fs::write(&seed_frasm, frasm_code).expect("write seed.frasm");

    let compile_out = Command::new(cli_bin())
        .arg(&seed_frasm)
        .arg(&example_pcap)
        .output()
        .expect("compile seed.frasm to example.pcap");
    assert!(compile_out.status.success());
    assert!(example_pcap.exists());

    let rev_out = Command::new(cli_bin())
        .arg("reverse")
        .arg(&example_pcap)
        .output()
        .expect("reverse example.pcap");
    assert!(
        rev_out.status.success(),
        "reverse failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    assert!(expected_example_frasm.exists());

    let rev_custom_out = Command::new(cli_bin())
        .arg("reverse")
        .arg(&example_pcap)
        .arg(&custom_reversed_frasm)
        .output()
        .expect("reverse example.pcap custom_rev.frasm");
    assert!(rev_custom_out.status.success());
    assert_eq!(
        fs::read_to_string(&custom_reversed_frasm).expect("read custom_rev.frasm"),
        fs::read_to_string(&expected_example_frasm).expect("read example.frasm")
    );

    let recompile_out = Command::new(cli_bin())
        .arg(&expected_example_frasm)
        .arg(&recompiled_pcap)
        .output()
        .expect("recompile example.frasm to recompiled.pcap");
    assert!(
        recompile_out.status.success(),
        "recompile failed: {}",
        String::from_utf8_lossy(&recompile_out.stderr)
    );
    assert!(recompiled_pcap.exists());
    assert_eq!(
        fs::read(&example_pcap).expect("read example.pcap"),
        fs::read(&recompiled_pcap).expect("read recompiled.pcap")
    );

    let trace_pcapng = temp.join("trace.pcapng");
    let expected_trace_frasm = temp.join("trace.frasm");
    fs::copy(&example_pcap, &trace_pcapng).expect("copy to trace.pcapng");

    let rev_pcapng_out = Command::new(cli_bin())
        .arg("reverse")
        .arg(&trace_pcapng)
        .output()
        .expect("reverse trace.pcapng");
    assert!(rev_pcapng_out.status.success());
    assert!(expected_trace_frasm.exists());
}

/// Verifies CLI collision guards so extensionless inputs on root compilation and `.frasm`-named
/// captures on `reverse` never overwrite the input file in place.
#[test]
fn test_cli_collision_guard_never_overwrites_input_file() {
    let temp = TempDir::new("cli_collision");

    let spec_no_ext = temp.join("spec_without_ext");
    let expected_spec_pcap = temp.join("spec_without_ext.pcap");
    let original_frasm_text = "\
host a { ip 10.0.0.1 mac 00:11:22:33:44:01 }
host b { ip 10.0.0.2 mac 00:11:22:33:44:02 }
compile {
    a -> b udp srcport 1234 dstport 5678 payload \"safe\"
}
";
    fs::write(&spec_no_ext, original_frasm_text).expect("write spec_without_ext");

    let fwd_out = Command::new(cli_bin())
        .arg(&spec_no_ext)
        .output()
        .expect("compile spec_without_ext");
    assert!(
        fwd_out.status.success(),
        "forward collision test failed: {}",
        String::from_utf8_lossy(&fwd_out.stderr)
    );
    assert!(expected_spec_pcap.exists());
    assert_eq!(
        fs::read_to_string(&spec_no_ext).expect("read original spec_without_ext"),
        original_frasm_text
    );

    let pcap_named_frasm = temp.join("capture_named.frasm");
    let expected_double_frasm = temp.join("capture_named.frasm.frasm");
    let original_pcap_bytes = fs::read(&expected_spec_pcap).expect("read binary pcap bytes");
    fs::write(&pcap_named_frasm, &original_pcap_bytes).expect("write capture_named.frasm");

    let rev_out = Command::new(cli_bin())
        .arg("reverse")
        .arg(&pcap_named_frasm)
        .output()
        .expect("reverse capture_named.frasm");
    assert!(
        rev_out.status.success(),
        "reverse collision test failed: {}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    assert!(expected_double_frasm.exists());
    assert_eq!(
        fs::read(&pcap_named_frasm).expect("read original capture_named.frasm"),
        original_pcap_bytes
    );
    let reversed_text = fs::read_to_string(&expected_double_frasm).expect("read reversed frasm");
    assert!(reversed_text.contains("compile"));
}

/// Verifies `frameassembly show <example.frasm>` prints the packet ladder table without creating
/// any `.pcap` file on disk.
#[test]
fn test_cli_show_prints_packet_ladder_without_writing_pcap() {
    let temp = TempDir::new("cli_show");
    let frasm_path = temp.join("ladder_demo.frasm");
    let unexpected_pcap_path = temp.join("ladder_demo.pcap");

    let sample_frasm = "\
host sw1 { mac 00:1c:73:00:00:01 }
host sw2 { mac 00:1c:73:00:00:02 }
compile {
    sw1 -> sw2 lldp chassisid \"sw1\" portid \"Eth1\" wait 5ms
    sw1 <- sw2 lldp chassisid \"sw2\" portid \"Eth2\" wait 5ms
}
";
    fs::write(&frasm_path, sample_frasm).expect("write ladder_demo.frasm");

    let show_out = Command::new(cli_bin())
        .arg("show")
        .arg(&frasm_path)
        .current_dir(temp.path())
        .output()
        .expect("run frameassembly show");
    assert!(
        show_out.status.success(),
        "frameassembly show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );

    let stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(stdout.contains("Source -> Destination"));
    assert!(stdout.contains("LLDP"));
    assert!(stdout.contains("00:1c:73:00:00:01"));
    assert!(
        !unexpected_pcap_path.exists(),
        "frameassembly show must not create a .pcap file on disk"
    );
}

/// Verifies flow-free `compile { ... }` compilation reports `Successfully parsed N hosts`
/// without `0 flows`.
#[test]
fn test_cli_flowless_summary() {
    let temp = TempDir::new("cli_flowless");
    let frasm_path = temp.join("flowless.frasm");
    fs::write(
        &frasm_path,
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile {\n    c -> s icmp echorequest id 1 seq 1\n}\n",
    )
    .expect("write flowless.frasm");
    let ok = Command::new(cli_bin())
        .arg(&frasm_path)
        .output()
        .expect("compile flowless");
    assert!(ok.status.success(), "flow-free .frasm must compile");
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(
        stdout.contains("Successfully parsed 2 hosts"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        !stdout.contains("0 flows"),
        "flow-free summary must omit '0 flows': {stdout}"
    );
}

/// Verifies `frameassembly -`, `- -`, `<in> -`, `- <out.pcap>`, `show -`, and `reverse -`
/// streaming workflows without leaving temporary artifacts on disk.
#[test]
fn test_cli_stdin_stdout_dash_streaming_pipeline() {
    let sample_frasm = "\
host client { ip 10.77.0.1 mac 00:11:22:33:44:01 }
host server { ip 10.77.0.2 mac 00:11:22:33:44:02 }
compile {
    client -> server dns query txid 0x4242 qname \"stream.local\" qtype \"a\" wait 5ms
    client <- server dns response txid 0x4242 qname \"stream.local\" qtype \"a\" rdata \"10.77.0.99\"
}
";

    // 1. `frameassembly -` writes PCAPNG to stdout and metadata summary to stderr
    let out_dash = run_cli_with_stdin(&["-"], sample_frasm.as_bytes());
    assert!(
        out_dash.status.success(),
        "frameassembly - failed: {}",
        String::from_utf8_lossy(&out_dash.stderr)
    );
    assert!(
        out_dash.stdout.len() > 28 && out_dash.stdout[0..4] == [0x0A, 0x0D, 0x0D, 0x0A],
        "frameassembly - stdout must emit PCAPNG magic"
    );
    let err_dash = String::from_utf8_lossy(&out_dash.stderr);
    assert!(
        err_dash.contains("Wrote <stdout>") && err_dash.contains("pcapng"),
        "expected <stdout> summary on stderr, got: {err_dash}"
    );

    // 2. `frameassembly - -` behaves identically
    let out_dash_dash = run_cli_with_stdin(&["-", "-"], sample_frasm.as_bytes());
    assert!(out_dash_dash.status.success());
    assert_eq!(out_dash_dash.stdout, out_dash.stdout);

    // 3. `frameassembly <file.frasm> -` compiles from disk directly to PCAPNG stdout
    let in_frasm = TempPath::new("stream_in", "frasm");
    fs::write(in_frasm.as_path(), sample_frasm).expect("write input frasm");
    let out_file_to_stdout = Command::new(cli_bin())
        .args([in_frasm.as_str(), "-"])
        .output()
        .expect("run frameassembly <in.frasm> -");
    assert!(out_file_to_stdout.status.success());
    assert_eq!(out_file_to_stdout.stdout, out_dash.stdout);

    // 4. `frameassembly - <out.pcap>` compiles stdin to classic libpcap file
    let out_pcap = TempPath::new("stream_out", "pcap");
    let out_stdin_to_file = run_cli_with_stdin(&["-", out_pcap.as_str()], sample_frasm.as_bytes());
    assert!(out_stdin_to_file.status.success());
    let classic_bytes = fs::read(out_pcap.as_path()).expect("read classic pcap");
    assert!(
        classic_bytes[0..4] == [0xd4, 0xc3, 0xb2, 0xa1]
            || classic_bytes[0..4] == [0xa1, 0xb2, 0xc3, 0xd4],
        "expected classic libpcap magic"
    );

    // 5. Overwrite guard rejects `.frasm` output path even when reading stdin `-`
    let bad_guard = run_cli_with_stdin(&["-", in_frasm.as_str()], sample_frasm.as_bytes());
    assert!(!bad_guard.status.success());
    assert!(String::from_utf8_lossy(&bad_guard.stderr).contains("Refusing to write binary PCAP"));

    // 6. `show -` accepts both `.frasm` source and binary PCAPNG on stdin
    let show_frasm = run_cli_with_stdin(&["show", "-"], sample_frasm.as_bytes());
    assert!(show_frasm.status.success());
    let ladder_from_src = String::from_utf8_lossy(&show_frasm.stdout);
    assert!(
        ladder_from_src.contains("DNS") && ladder_from_src.contains("5.000"),
        "show - from .frasm missing DNS / 5.000ms row:\n{ladder_from_src}"
    );

    let show_pcapng = run_cli_with_stdin(&["show", "-"], &out_dash.stdout);
    assert!(show_pcapng.status.success());
    let ladder_from_cap = String::from_utf8_lossy(&show_pcapng.stdout);
    assert!(
        ladder_from_cap.contains("DNS") && ladder_from_cap.contains("5.000"),
        "show - from PCAPNG missing DNS / 5.000ms row:\n{ladder_from_cap}"
    );

    // 7. `reverse -`, `reverse - <out.frasm>`, and `reverse <in.pcapng> -`
    let rev_stdout = run_cli_with_stdin(&["reverse", "-"], &out_dash.stdout);
    assert!(rev_stdout.status.success());
    let reversed_text = String::from_utf8_lossy(&rev_stdout.stdout);
    assert!(reversed_text.contains("dns query") && reversed_text.contains("stream.local"));
    assert!(String::from_utf8_lossy(&rev_stdout.stderr).contains("Wrote <stdout>"));

    let rev_out_file = TempPath::new("stream_rev", "frasm");
    let rev_to_file =
        run_cli_with_stdin(&["reverse", "-", rev_out_file.as_str()], &out_dash.stdout);
    assert!(rev_to_file.status.success());
    assert_eq!(
        fs::read_to_string(rev_out_file.as_path()).expect("read reversed frasm"),
        reversed_text
    );

    let in_pcapng = TempPath::new("stream_in", "pcapng");
    fs::write(in_pcapng.as_path(), &out_dash.stdout).expect("write input pcapng");
    let rev_file_to_stdout = Command::new(cli_bin())
        .args(["reverse", in_pcapng.as_str(), "-"])
        .output()
        .expect("run frameassembly reverse <in.pcapng> -");
    assert!(rev_file_to_stdout.status.success());
    assert_eq!(
        String::from_utf8_lossy(&rev_file_to_stdout.stdout),
        reversed_text
    );
}

// ============================================================================
// 2. `update` Help Symmetry, Zero-Flag Enforcement & Legacy Rejections
// ============================================================================

/// Verifies `frameassembly help update`, `frameassembly update -h`, and `frameassembly update --help`
/// exit `0`, render identical help text describing updating `frameassembly`, visibly show global
/// `-h`/`--help` and `-V`/`--version`, and omit `-o`/`--output` and `-c`/`--confidential`.
#[test]
fn test_update_help_subcommand_short_and_long_flags_match_and_hide_flags() {
    let variants: &[&[&str]] = &[
        &["help", "update"],
        &["update", "-h"],
        &["update", "--help"],
    ];

    let mut canonical_help: Option<String> = None;
    for args in variants {
        let out = run_frameassembly(args);
        assert_eq!(out.status.code(), Some(0), "{args:?} must exit 0");
        assert!(out.stderr.is_empty(), "{args:?} must emit empty stderr");

        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let lower = text.to_ascii_lowercase();
        assert!(
            lower.contains("update") && lower.contains("frameassembly"),
            "{args:?} must describe updating frameassembly:\n{text}"
        );
        assert!(text.contains("Usage: frameassembly update"));
        for visible in ["-h", "--help", "-V", "--version"] {
            assert!(
                text.contains(visible),
                "{args:?} must visibly list global flag '{visible}':\n{text}"
            );
        }
        for omitted in ["-o", "--output", "-c", "--confidential"] {
            assert!(
                !text.contains(omitted),
                "{args:?} must omit '{omitted}':\n{text}"
            );
        }

        if let Some(prev) = &canonical_help {
            assert_eq!(&text, prev, "help mismatch on {args:?}");
        } else {
            canonical_help = Some(text);
        }
    }
}

/// Verifies `frameassembly update` accepts zero flags and zero positional arguments, exiting `2`
/// on unknown flags or unexpected positional tokens via `clap`.
#[test]
fn test_update_rejects_unknown_flags_and_extra_positional_args_via_clap() {
    for bad_flag in ["--unknown-flag", "--force", "--check", "--yes", "-y"] {
        let out = run_frameassembly(&["update", bad_flag]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "'update {bad_flag}' must exit 2"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains(bad_flag));
    }

    let pkg_ver_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    for extra_arg in ["extra_positional_arg", pkg_ver_tag.as_str(), "capture.pcap"] {
        let out = run_frameassembly(&["update", extra_arg]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "'update {extra_arg}' must exit 2"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains(extra_arg));
    }
}

/// Verifies `-o` / `--output`, `--show`, and `--reverse` passed alongside `update` are rejected
/// naturally by `clap` with exit code `2`.
#[test]
fn test_update_rejects_output_show_and_reverse_flags_via_clap() {
    let cases: &[(&[&str], &str)] = &[
        (&["update", "-o", "foo"], "-o"),
        (&["update", "--output", "foo"], "--output"),
        (&["update", "--output=foo"], "--output"),
        (&["update", "-ofoo"], "-o"),
        (&["update", "--show"], "--show"),
        (&["update", "--reverse"], "--reverse"),
    ];

    for &(args, expected_flag) in cases {
        let out = run_frameassembly(args);
        assert_eq!(out.status.code(), Some(2), "{args:?} must exit 2 via clap");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_flag),
            "{args:?} stderr missing '{expected_flag}':\n{stderr}"
        );
    }
}

// ============================================================================
// 3. Cross-Platform Slimmed Installers & Four-Shell Completions
// ============================================================================

/// Verifies `frameassembly show` exits `0` silently on `ErrorKind::BrokenPipe` when piped to an
/// early-closing reader (exceeding the OS pipe buffer so `write_all` hits `EPIPE`).
#[test]
fn test_show_broken_pipe_exits_zero_silently() {
    let temp = TempDir::new("broken_pipe_show");
    let frasm_path = temp.join("large_ladder.frasm");
    fs::write(
        &frasm_path,
        r#"
            host cli { ip 192.0.2.10 mac 00:11:22:33:44:01 }
            host srv { ip 192.0.2.20 mac 00:11:22:33:44:02 }
            compile {
                repeat 4000 {
                    cli -> srv http get uri "/api/v1/healthcheck/status" hosthdr "api.example.test" wait 1ms
                }
            }
        "#,
    )
    .expect("write large_ladder.frasm");

    let mut child = Command::new(cli_bin())
        .arg("show")
        .arg(&frasm_path)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn frameassembly show");

    let mut head_buf = [0u8; 32];
    {
        let mut out_pipe = child.stdout.take().expect("take child stdout");
        out_pipe
            .read_exact(&mut head_buf)
            .expect("read initial ladder bytes");
    }
    let finished = child
        .wait_with_output()
        .expect("wait for frameassembly show");
    assert_eq!(
        finished.status.code(),
        Some(0),
        "BrokenPipe on 'show' must exit 0, got {:?} with stderr:\n{}",
        finished.status,
        String::from_utf8_lossy(&finished.stderr)
    );
    assert!(
        finished.stderr.is_empty(),
        "BrokenPipe on 'show' must not print panic/error stderr:\n{}",
        String::from_utf8_lossy(&finished.stderr)
    );
}

/// Verifies `frameassembly reverse` rejects `.pcap`/`.pcapng` output extensions and `input == output`
/// without creating bogus output files or clobbering the input capture.
#[test]
fn test_reverse_rejects_pcap_output_and_in_place_overwrite() {
    let temp = TempDir::new("reverse_overwrite_guard");
    let src_frasm = temp.join("seed.frasm");
    let in_pcap = temp.join("a.pcap");
    let out_pcap = temp.join("b.pcap");
    let out_pcapng = temp.join("b.pcapng");

    fs::write(
        &src_frasm,
        "host a { ip 10.0.0.1 mac 00:11:22:33:44:01 }\nhost b { ip 10.0.0.2 mac 00:11:22:33:44:02 }\ncompile { a -> b dns qname \"example.test\" }\n",
    )
    .unwrap();
    let comp = run_frameassembly(&[src_frasm.to_str().unwrap(), in_pcap.to_str().unwrap()]);
    assert!(comp.status.success(), "compile seed.frasm failed");
    let orig_bytes = fs::read(&in_pcap).expect("read original a.pcap");

    for bad_target in [&out_pcap, &out_pcapng, &in_pcap] {
        let reverse_result = run_frameassembly(&[
            "reverse",
            in_pcap.to_str().unwrap(),
            bad_target.to_str().unwrap(),
        ]);
        assert!(
            !reverse_result.status.success(),
            "reverse must reject unsafe output path {}",
            bad_target.display()
        );
    }
    assert!(
        !out_pcap.exists(),
        "b.pcap must not be created by rejected reverse"
    );
    assert!(
        !out_pcapng.exists(),
        "b.pcapng must not be created by rejected reverse"
    );
    assert_eq!(
        fs::read(&in_pcap).expect("a.pcap must survive"),
        orig_bytes,
        "a.pcap must remain byte-identical after rejected reverse a.pcap a.pcap"
    );
}

/// Verifies `frameassembly` refuses in-place overwrite when input and output are hardlinked or symlinked to the same inode.
#[cfg(unix)]
#[test]
fn test_cli_same_inode_hardlink_and_symlink_overwrite_guards() {
    let temp = TempDir::new("same_inode_guard");
    let src_frasm = temp.join("prog.frasm");
    let src_content = "host a { ip 10.0.0.1 mac 00:11:22:33:44:01 }\nhost b { ip 10.0.0.2 mac 00:11:22:33:44:02 }\ncompile { a -> b dns qname \"example.test\" }\n";
    fs::write(&src_frasm, src_content).expect("write prog.frasm");

    let hardlink_frasm = temp.join("prog_hardlink.pcap");
    fs::hard_link(&src_frasm, &hardlink_frasm).expect("create hardlink");
    let symlink_frasm = temp.join("prog_symlink.pcap");
    std::os::unix::fs::symlink(&src_frasm, &symlink_frasm).expect("create symlink");

    for bad_out in [&hardlink_frasm, &symlink_frasm] {
        let res = run_frameassembly(&[src_frasm.to_str().unwrap(), bad_out.to_str().unwrap()]);
        assert!(
            !res.status.success(),
            "compile must reject same-inode output {}",
            bad_out.display()
        );
        assert_eq!(
            fs::read_to_string(&src_frasm).expect("read surviving prog.frasm"),
            src_content
        );
    }

    let in_pcap = temp.join("cap.pcap");
    let comp = run_frameassembly(&[src_frasm.to_str().unwrap(), in_pcap.to_str().unwrap()]);
    assert!(comp.status.success(), "compile cap.pcap failed");
    let orig_pcap = fs::read(&in_pcap).expect("read cap.pcap");

    let hardlink_pcap = temp.join("cap_hardlink.frasm");
    fs::hard_link(&in_pcap, &hardlink_pcap).expect("create pcap hardlink");
    let symlink_pcap = temp.join("cap_symlink.frasm");
    std::os::unix::fs::symlink(&in_pcap, &symlink_pcap).expect("create pcap symlink");

    for bad_out in [&hardlink_pcap, &symlink_pcap] {
        let res = run_frameassembly(&[
            "reverse",
            in_pcap.to_str().unwrap(),
            bad_out.to_str().unwrap(),
        ]);
        assert!(
            !res.status.success(),
            "reverse must reject same-inode output {}",
            bad_out.display()
        );
        assert_eq!(
            fs::read(&in_pcap).expect("read surviving cap.pcap"),
            orig_pcap
        );
    }
}

/// Verifies `-o`/`--output <FILE>` and `--output=<FILE>` on both root compile and `reverse`,
/// mutual exclusion with positional `[OUTPUT]` (exit code 2), and overwrite protection via `-o`.
#[test]
fn test_cli_output_flag_mutual_exclusion_and_overwrite_guards() {
    let temp = TempDir::new("cli_output_flag");
    let source_path = temp.join("source.frasm");
    let protected_source_path = temp.join("protected.frasm");
    let sample_source = "\
host client { ip 10.1.2.3 mac 00:11:22:33:44:01 }
host server { ip 10.1.2.4 mac 00:11:22:33:44:02 }
compile {
    client -> server dns query txid 0x1234 qname \"example.test\" qtype \"a\" wait 2ms
    client <- server dns response txid 0x1234 qname \"example.test\" qtype \"a\" rdata \"10.1.2.4\"
}
";
    fs::write(&source_path, sample_source).expect("write source.frasm");
    fs::write(&protected_source_path, sample_source).expect("write protected.frasm");

    // Root compile with `-o`, `--output`, and `--output=`
    let out_short = temp.join("short.pcap");
    let out_long = temp.join("long.pcap");
    let out_equals = temp.join("equals.pcapng");
    let short_result = run_frameassembly(&[
        source_path.to_str().unwrap(),
        "-o",
        out_short.to_str().unwrap(),
    ]);
    assert!(
        short_result.status.success(),
        "root compile -o failed: {}",
        String::from_utf8_lossy(&short_result.stderr)
    );
    let long_result = run_frameassembly(&[
        "--output",
        out_long.to_str().unwrap(),
        source_path.to_str().unwrap(),
    ]);
    assert!(
        long_result.status.success(),
        "root compile --output failed: {}",
        String::from_utf8_lossy(&long_result.stderr)
    );
    let equals_arg = format!("--output={}", out_equals.display());
    let equals_result = run_frameassembly(&[source_path.to_str().unwrap(), &equals_arg]);
    assert!(
        equals_result.status.success(),
        "root compile --output= failed: {}",
        String::from_utf8_lossy(&equals_result.stderr)
    );
    let pcap_bytes = fs::read(&out_short).expect("read short.pcap");
    assert_eq!(pcap_bytes, fs::read(&out_long).expect("read long.pcap"));
    assert_eq!(
        &fs::read(&out_equals).expect("read equals.pcapng")[0..4],
        &[0x0A, 0x0D, 0x0D, 0x0A]
    );

    // `reverse` with `-o`, `--output`, and `--output=`
    let rev_short = temp.join("rev_short.frasm");
    let rev_long = temp.join("rev_long.frasm");
    let rev_equals = temp.join("rev_equals.frasm");
    let rev_short_result = run_frameassembly(&[
        "reverse",
        out_short.to_str().unwrap(),
        "-o",
        rev_short.to_str().unwrap(),
    ]);
    assert!(
        rev_short_result.status.success(),
        "reverse -o failed: {}",
        String::from_utf8_lossy(&rev_short_result.stderr)
    );
    let rev_long_result = run_frameassembly(&[
        "reverse",
        "--output",
        rev_long.to_str().unwrap(),
        out_short.to_str().unwrap(),
    ]);
    assert!(
        rev_long_result.status.success(),
        "reverse --output failed: {}",
        String::from_utf8_lossy(&rev_long_result.stderr)
    );
    let rev_equals_arg = format!("--output={}", rev_equals.display());
    let rev_equals_result =
        run_frameassembly(&["reverse", out_short.to_str().unwrap(), &rev_equals_arg]);
    assert!(
        rev_equals_result.status.success(),
        "reverse --output= failed: {}",
        String::from_utf8_lossy(&rev_equals_result.stderr)
    );
    let reversed_text = fs::read_to_string(&rev_short).expect("read rev_short.frasm");
    assert_eq!(
        reversed_text,
        fs::read_to_string(&rev_long).expect("read rev_long.frasm")
    );
    assert_eq!(
        reversed_text,
        fs::read_to_string(&rev_equals).expect("read rev_equals.frasm")
    );

    // Mutual exclusion (`exit code 2`) when `-o`/`--output` is combined with positional `[OUTPUT]`
    for conflict_args in [
        [
            source_path.to_str().unwrap(),
            out_short.to_str().unwrap(),
            "-o",
            out_long.to_str().unwrap(),
        ]
        .as_slice(),
        [
            "reverse",
            out_short.to_str().unwrap(),
            rev_short.to_str().unwrap(),
            "--output",
            rev_long.to_str().unwrap(),
        ]
        .as_slice(),
    ] {
        let conflict = Command::new(cli_bin())
            .args(conflict_args)
            .env("NO_COLOR", "1")
            .output()
            .expect("run conflicting output args");
        assert_eq!(
            conflict.status.code(),
            Some(2),
            "expected clap conflict exit code 2 for {conflict_args:?}, got stderr:\n{}",
            String::from_utf8_lossy(&conflict.stderr)
        );
    }

    // Overwrite protection via `-o` (`.frasm` on root compile; `.pcap`/`.pcapng`/`input == output` on `reverse`)
    let blocked_compile = run_frameassembly(&[
        source_path.to_str().unwrap(),
        "-o",
        protected_source_path.to_str().unwrap(),
    ]);
    assert!(!blocked_compile.status.success());
    assert_eq!(
        fs::read_to_string(&protected_source_path).expect("protected.frasm intact"),
        sample_source
    );

    let blocked_pcap = temp.join("blocked.pcap");
    let blocked_pcapng = temp.join("blocked.pcapng");
    for bad_target in [&blocked_pcap, &blocked_pcapng, &out_short] {
        let blocked_reverse = run_frameassembly(&[
            "reverse",
            out_short.to_str().unwrap(),
            "-o",
            bad_target.to_str().unwrap(),
        ]);
        assert!(
            !blocked_reverse.status.success(),
            "reverse -o must reject {}",
            bad_target.display()
        );
    }
    assert!(!blocked_pcap.exists());
    assert!(!blocked_pcapng.exists());
    assert_eq!(fs::read(&out_short).expect("short.pcap intact"), pcap_bytes);
}

/// Verifies `frameassembly reverse -c` / `--confidential` fails fast with an actionable TTY error
/// when stdin/stderr are piped non-interactively and creates no output file.
#[test]
fn test_cli_reverse_confidential_fails_fast_without_tty() {
    let temp = TempDir::new("reverse_confidential_no_tty");
    let source_path = temp.join("seed.frasm");
    let capture_path = temp.join("capture.pcap");
    let output_path = temp.join("sanitized.frasm");

    fs::write(
        &source_path,
        "host h1 { ip 10.20.30.40 mac 00:50:56:11:22:33 }\n\
         host h2 { ip 10.20.30.50 mac 00:50:56:44:55:66 }\n\
         compile { h1 -> h2 dns query qname \"internal.corp\" }\n",
    )
    .expect("write seed.frasm");
    let compiled = run_frameassembly(&[
        source_path.to_str().unwrap(),
        "-o",
        capture_path.to_str().unwrap(),
    ]);
    assert!(compiled.status.success(), "compile seed.frasm failed");

    for flag in ["-c", "--confidential"] {
        let output = run_frameassembly(&[
            "reverse",
            flag,
            capture_path.to_str().unwrap(),
            "-o",
            output_path.to_str().unwrap(),
        ]);
        assert!(
            !output.status.success(),
            "reverse {flag} must fail fast without a TTY"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.to_ascii_lowercase().contains("tty")
                || stderr.to_ascii_lowercase().contains("terminal"),
            "reverse {flag} non-TTY error should mention terminal/TTY, got:\n{stderr}"
        );
        assert!(
            !output_path.exists(),
            "reverse {flag} must not write output when failing fast"
        );
    }
}

/// Verifies all four shell completion scripts (`frameassembly.bash`, `_frameassembly`,
/// `frameassembly.fish`, `frameassembly.ps1`) complete all 5 subcommands including `update`,
/// include `-o`/`--output`/`-c`/`--confidential`/`-h`/`--help`/`-V`/`--version`,
/// include `.frasm`/`.pcap`/`.pcapng`, and contain zero NULs or legacy `.fasm` tokens.
#[test]
fn test_all_four_shell_completion_scripts_complete_five_subcommands_including_update() {
    let completions_dir = repo_root().join("contrib/completions");
    for name in [
        "frameassembly.bash",
        "_frameassembly",
        "frameassembly.fish",
        "frameassembly.ps1",
    ] {
        let bytes = fs::read(completions_dir.join(name)).expect("read completion script");
        assert!(!bytes.is_empty() && !bytes.contains(&0));
        let text = String::from_utf8(bytes).expect("valid UTF-8 completion script");
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(text.contains(sub), "{name} must complete '{sub}'");
        }
        for flag in [
            "-o",
            "--output",
            "-c",
            "--confidential",
            "-h",
            "--help",
            "-V",
            "--version",
        ] {
            assert!(text.contains(flag), "{name} must complete '{flag}'");
        }
        assert!(
            text.contains(".frasm") && text.contains(".pcap") && text.contains(".pcapng"),
            "{name} must complete .frasm/.pcap/.pcapng paths"
        );
        assert!(!text.contains(".fasm"), "{name} must not reference .fasm");
    }
}

// ============================================================================
// 4. Unix Live Installer, Bash Completion & Hermetic Self-Update E2E Tests
// ============================================================================

/// Unix-specific execution tests for `install.sh`, `bash -n` / `COMPREPLY`, and hermetic
/// `frameassembly update` binary self-replacement.
#[cfg(unix)]
mod unix_installer_and_updater_tests {
    use super::{EXPECTED_SUBCOMMANDS, TempDir, cli_bin, repo_root};
    use sha2::{Digest, Sha256};
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    /// Writes an executable POSIX shell script with mode `0755`.
    fn write_executable_script(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create script parent");
        }
        fs::write(path, content).expect("write script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    }

    /// Computes the lowercase 64-character hex SHA-256 digest of `file_path`.
    fn compute_file_sha256_hex(file_path: &Path) -> String {
        let digest = Sha256::digest(fs::read(file_path).expect("read file for sha256"));
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    /// Searches `PATH` (plus `/usr/bin` and `/bin`) for an executable host utility.
    fn find_host_tool(name: &str) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        dirs.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
        dirs.into_iter()
            .map(|d| d.join(name))
            .find(|c| c.is_file() && c.metadata().is_ok_and(|m| m.mode() & 0o111 != 0))
    }

    /// Populates a minimal isolated `mock_bin` with symlinks to host POSIX utilities plus an
    /// offline `curl` shim driven by `MOCK_*` environment variables.
    fn setup_hermetic_mock_bin(mock_bin: &Path) {
        fs::create_dir_all(mock_bin).expect("create mock_bin");
        for tool in ["cat", "cp", "chmod", "tar", "gzip"] {
            if let Some(src) = find_host_tool(tool) {
                let dst = mock_bin.join(tool);
                if !dst.exists() {
                    symlink(&src, &dst).expect("symlink tool");
                }
            }
        }
        let curl_shim = r#"#!/bin/sh
set -eu
out_file=""
write_out=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out_file="$2"; shift 2 ;;
        -w) write_out="$2"; shift 2 ;;
        --proto) shift 2 ;;
        --tlsv1.2|-fsSL|-fsSLI) shift ;;
        http://*|https://*) url="$1"; shift ;;
        *) shift ;;
    esac
done
if [ -n "$write_out" ]; then
    [ -n "${MOCK_EFFECTIVE_URL:-}" ] && { printf '%s\n' "$MOCK_EFFECTIVE_URL"; exit 0; }
    exit 22
fi
case "$url" in
    *index.crates.io/fr/am/frameassembly)
        [ -n "${MOCK_CRATES_NDJSON_FILE:-}" ] && [ -f "$MOCK_CRATES_NDJSON_FILE" ] && { cat "$MOCK_CRATES_NDJSON_FILE"; exit 0; }
        exit 22 ;;
    */SHA256SUMS.txt)
        [ -n "$out_file" ] && [ -n "${MOCK_SUMS_FILE:-}" ] && [ -f "$MOCK_SUMS_FILE" ] && { cp "$MOCK_SUMS_FILE" "$out_file"; exit 0; }
        exit 22 ;;
    *.tar.gz)
        [ -n "$out_file" ] && [ -n "${MOCK_ARCHIVE_FILE:-}" ] && [ -f "$MOCK_ARCHIVE_FILE" ] && { cp "$MOCK_ARCHIVE_FILE" "$out_file"; exit 0; }
        exit 22 ;;
    *) exit 22 ;;
esac
"#;
        write_executable_script(&mock_bin.join("curl"), curl_shim);
    }

    /// Builds a `Command` invoking `exe update` inside a hermetic `HOME` / `CARGO_HOME` / `PATH`.
    fn hermetic_update_cmd(exe: &Path, mock_bin: &Path, home: &Path, cargo_home: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.arg("update")
            .env("PATH", mock_bin)
            .env("HOME", home)
            .env("CARGO_HOME", cargo_home)
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("ZDOTDIR", home)
            .env_remove("CC");
        cmd
    }

    /// Executes `sh <installer> --offline <archive> [extra_args...]` in isolated temp directories.
    fn run_offline_installer(
        installer: &Path,
        archive: &Path,
        home: &Path,
        tmp: &Path,
        extra_args: &[&str],
    ) -> Output {
        Command::new("sh")
            .arg(installer)
            .arg("--offline")
            .arg(archive)
            .args(extra_args)
            .env("HOME", home)
            .env("CARGO_HOME", home.join(".cargo_absent"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("TMPDIR", tmp)
            .output()
            .expect("run install.sh --offline")
    }

    /// Verifies `sh install.sh --help` and `sh install.sh --dry-run` (default `/releases/latest`,
    /// `--version`, `--install-dir`, and `FRAMEASSEMBLY_VERSION`) exit `0` with zero disk writes.
    #[test]
    fn test_install_sh_help_and_dry_run_execution() {
        let install_sh = repo_root().join("install.sh");

        let sh_syntax = Command::new("sh")
            .args(["-n"])
            .arg(&install_sh)
            .output()
            .expect("run sh -n install.sh");
        assert!(
            sh_syntax.status.success(),
            "sh -n install.sh failed: {}",
            String::from_utf8_lossy(&sh_syntax.stderr)
        );

        for help_flag in ["--help", "-h"] {
            let help_out = Command::new("sh")
                .arg(&install_sh)
                .arg(help_flag)
                .current_dir(repo_root())
                .output()
                .expect("run sh install.sh --help");
            assert_eq!(help_out.status.code(), Some(0));
            let stdout = String::from_utf8_lossy(&help_out.stdout);
            for required in [
                "cargo install frameassembly",
                "--version",
                "--install-dir",
                "--offline",
                "--checksums",
                "--dry-run",
                "--no-completions",
            ] {
                assert!(
                    stdout.contains(required),
                    "missing '{required}' in:\n{stdout}"
                );
            }
        }

        let temp = TempDir::new("install_dry_run");
        let isolated_home = temp.join("home");
        let custom_dir = temp.join("custom_bin");
        let fallback_bin = temp.join("fallback_bin");
        fs::create_dir_all(&isolated_home).unwrap();
        write_executable_script(&fallback_bin.join("curl"), "#!/bin/sh\nexit 0\n");

        let mut path_entries: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        path_entries.push(fallback_bin);
        let joined_path = std::env::join_paths(path_entries).unwrap_or_else(|_| OsString::new());

        // Default dry-run targets `/releases/latest/download/`
        let dry_default = Command::new("sh")
            .arg(&install_sh)
            .args(["--dry-run", "--no-completions"])
            .current_dir(repo_root())
            .env("HOME", &isolated_home)
            .env("CARGO_HOME", isolated_home.join(".cargo_absent"))
            .env_remove("FRAMEASSEMBLY_VERSION")
            .env("PATH", &joined_path)
            .output()
            .expect("run sh install.sh --dry-run");
        assert_eq!(dry_default.status.code(), Some(0));
        let dry_default_out = String::from_utf8_lossy(&dry_default.stdout);
        assert!(dry_default_out.contains("/releases/latest/download/"));
        assert!(dry_default_out.contains("Dry run completed successfully."));
        assert!(!isolated_home.join(".local/bin/frameassembly").exists());

        // Explicit `--version` + `--install-dir` dry-run
        let pkg_ver = env!("CARGO_PKG_VERSION");
        let dry_pinned = Command::new("sh")
            .arg(&install_sh)
            .arg("--version")
            .arg(pkg_ver)
            .arg("--install-dir")
            .arg(&custom_dir)
            .arg("--dry-run")
            .current_dir(repo_root())
            .env("HOME", &isolated_home)
            .env("PATH", &joined_path)
            .output()
            .expect("run pinned sh install.sh --dry-run");
        assert_eq!(dry_pinned.status.code(), Some(0));
        let dry_pinned_out = String::from_utf8_lossy(&dry_pinned.stdout);
        assert!(dry_pinned_out.contains(&format!("/releases/download/v{pkg_ver}/")));
        assert!(dry_pinned_out.contains(&custom_dir.display().to_string()));
        assert!(!custom_dir.exists());

        // `FRAMEASSEMBLY_VERSION` env override dry-run
        let dry_env = Command::new("sh")
            .arg(&install_sh)
            .arg("--dry-run")
            .current_dir(repo_root())
            .env("HOME", &isolated_home)
            .env("FRAMEASSEMBLY_VERSION", pkg_ver)
            .env("PATH", &joined_path)
            .output()
            .expect("run env-pinned sh install.sh --dry-run");
        assert_eq!(dry_env.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&dry_env.stdout).contains(&format!("(v{pkg_ver})")));

        // Unset HOME without `--install-dir` exits 1 cleanly instead of `set -u` unbound crash
        let no_home = Command::new("sh")
            .arg(&install_sh)
            .arg("--dry-run")
            .current_dir(repo_root())
            .env_remove("HOME")
            .env_remove("CARGO_HOME")
            .env("PATH", &joined_path)
            .output()
            .expect("run sh install.sh without HOME");
        assert_eq!(no_home.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&no_home.stderr).contains("HOME is unset"),
            "expected explicit HOME error, got: {}",
            String::from_utf8_lossy(&no_home.stderr)
        );
    }

    /// Verifies `sh install.sh --offline` fails closed on missing or tampered `SHA256SUMS.txt`,
    /// honors `--no-completions` and `--checksums`, copies bundled completions when enabled, and
    /// atomically replaces an existing binary inode via `mv -f` when SHA-256 matches.
    #[test]
    fn test_install_sh_offline_sha256_fail_closed_and_atomic_inode_swap() {
        let Some(tar_exe) = find_host_tool("tar") else {
            return;
        };
        if !["sha256sum", "shasum", "openssl"]
            .into_iter()
            .any(|t| find_host_tool(t).is_some())
        {
            return;
        }

        let temp = TempDir::new("install_offline");
        let (home, bundle_src, dist_dir, tmp_dir) = (
            temp.join("home"),
            temp.join("bundle_src"),
            temp.join("dist"),
            temp.join("tmp"),
        );
        for d in [&home, &bundle_src, &dist_dir, &tmp_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(bundle_src.join("completions")).unwrap();

        let temp_installer = temp.join("install.sh");
        fs::copy(repo_root().join("install.sh"), &temp_installer).unwrap();
        let pkg_ver = env!("CARGO_PKG_VERSION");
        write_executable_script(
            &bundle_src.join("frameassembly"),
            &format!("#!/bin/sh\necho \"frameassembly {pkg_ver}\"\n"),
        );
        fs::write(
            bundle_src.join("completions/frameassembly.bash"),
            "# bundled completion\n",
        )
        .unwrap();

        let archive_name = "frameassembly-linux-x64.tar.gz";
        let archive_path = dist_dir.join(archive_name);
        let tar_st = Command::new(tar_exe)
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&bundle_src)
            .args(["frameassembly", "completions"])
            .status()
            .unwrap();
        assert!(tar_st.success());

        let dest_bin = home.join(".local/bin/frameassembly");
        let bash_comp_dest = home.join(".local/share/bash-completion/completions/frameassembly");

        // 1. Missing SHA256SUMS.txt -> exit 1
        let missing = run_offline_installer(
            &temp_installer,
            &archive_path,
            &home,
            &tmp_dir,
            &["--no-completions"],
        );
        assert_eq!(missing.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&missing.stderr).contains("SHA256SUMS.txt"));
        assert!(!dest_bin.exists());

        // 2. Tampered SHA256SUMS.txt -> exit 1
        let sums_path = dist_dir.join("SHA256SUMS.txt");
        fs::write(&sums_path, format!("{}  {archive_name}\n", "0".repeat(64))).unwrap();
        let bad = run_offline_installer(
            &temp_installer,
            &archive_path,
            &home,
            &tmp_dir,
            &["--no-completions"],
        );
        assert_eq!(bad.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("SHA-256 checksum mismatch"));
        assert!(!dest_bin.exists());

        // 3. Valid `--checksums` file + `--no-completions` -> atomic inode replacement, zero completions
        write_executable_script(&dest_bin, "old-inode-payload");
        let old_ino = fs::metadata(&dest_bin).unwrap().ino();
        let mut pinned_old_fd = File::open(&dest_bin).unwrap();

        let real_hash = compute_file_sha256_hex(&archive_path);
        let alt_sums = temp.join("custom_sums.txt");
        fs::write(&alt_sums, format!("{real_hash}  {archive_name}\n")).unwrap();
        let alt_sums_str = alt_sums.to_str().unwrap();
        let ok_no_comp = run_offline_installer(
            &temp_installer,
            &archive_path,
            &home,
            &tmp_dir,
            &["--checksums", alt_sums_str, "--no-completions"],
        );
        assert_eq!(ok_no_comp.status.code(), Some(0));

        let new_meta = fs::metadata(&dest_bin).unwrap();
        assert_ne!(
            new_meta.ino(),
            old_ino,
            "install.sh must replace via new inode"
        );
        assert!(new_meta.permissions().mode() & 0o111 != 0);
        assert!(!bash_comp_dest.exists());

        let mut old_contents = String::new();
        pinned_old_fd.read_to_string(&mut old_contents).unwrap();
        assert_eq!(old_contents, "old-inode-payload");

        for entry in fs::read_dir(dest_bin.parent().unwrap()).unwrap().flatten() {
            assert!(!entry.file_name().to_string_lossy().contains(".tmp"));
        }

        // 4. Auto-discovered SHA256SUMS.txt without `--no-completions` -> copies bundled completions
        fs::write(&sums_path, format!("{real_hash}  {archive_name}\n")).unwrap();
        let ok_with_comp =
            run_offline_installer(&temp_installer, &archive_path, &home, &tmp_dir, &[]);
        assert_eq!(ok_with_comp.status.code(), Some(0));
        assert_eq!(
            fs::read_to_string(&bash_comp_dest).unwrap(),
            "# bundled completion\n"
        );
    }

    /// Verifies `bash -n` syntax validity and live `_frameassembly` Tab-completion `COMPREPLY`
    /// output for position 1, prefix `up`, `update` (zero args), and `help` (all 5 subcommands).
    #[test]
    fn test_bash_completion_syntax_and_live_tab_completion_for_update() {
        let Some(bash_exe) = find_host_tool("bash") else {
            return;
        };

        let bash_comp = repo_root().join("contrib/completions/frameassembly.bash");
        let install_sh = repo_root().join("install.sh");
        for script in [&bash_comp, &install_sh] {
            let syntax = Command::new(&bash_exe)
                .arg("-n")
                .arg(script)
                .output()
                .unwrap();
            assert!(
                syntax.status.success(),
                "bash -n failed on {}:\n{}",
                script.display(),
                String::from_utf8_lossy(&syntax.stderr)
            );
        }

        let temp = TempDir::new("bash_comp_live");
        fs::write(
            temp.join("demo.frasm"),
            "host a { ip 10.0.0.1 }\ncompile {}\n",
        )
        .unwrap();
        fs::write(temp.join("capture.pcap"), b"pcap").unwrap();
        fs::write(temp.join("notes.txt"), "ignore").unwrap();

        let probe_script = r#"
            set -eu
            source "$1"
            COMP_WORDS=(frameassembly ""); COMP_CWORD=1; _frameassembly
            printf 'POS1:%s\n' "${COMPREPLY[*]}"
            COMP_WORDS=(frameassembly "up"); COMP_CWORD=1; _frameassembly
            printf 'PREFIX_UP:%s\n' "${COMPREPLY[*]}"
            COMP_WORDS=(frameassembly update ""); COMP_CWORD=2; _frameassembly
            printf 'AFTER_UPDATE:%s\n' "${COMPREPLY[*]}"
            COMP_WORDS=(frameassembly help ""); COMP_CWORD=2; _frameassembly
            printf 'AFTER_HELP:%s\n' "${COMPREPLY[*]}"
            COMP_WORDS=(frameassembly "-"); COMP_CWORD=1; _frameassembly
            printf 'ROOT_FLAGS:%s\n' "${COMPREPLY[*]}"
            COMP_WORDS=(frameassembly reverse "-"); COMP_CWORD=2; _frameassembly
            printf 'REV_FLAGS:%s\n' "${COMPREPLY[*]}"
        "#;

        let out = Command::new(&bash_exe)
            .args(["-c", probe_script, "bash"])
            .arg(&bash_comp)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(out.status.success());

        let stdout = String::from_utf8_lossy(&out.stdout);
        let (
            mut pos1,
            mut prefix_up,
            mut after_update,
            mut after_help,
            mut root_flags,
            mut rev_flags,
        ) = ("", "", "", "", "", "");
        for line in stdout.lines() {
            if let Some(v) = line.strip_prefix("POS1:") {
                pos1 = v;
            } else if let Some(v) = line.strip_prefix("PREFIX_UP:") {
                prefix_up = v;
            } else if let Some(v) = line.strip_prefix("AFTER_UPDATE:") {
                after_update = v;
            } else if let Some(v) = line.strip_prefix("AFTER_HELP:") {
                after_help = v;
            } else if let Some(v) = line.strip_prefix("ROOT_FLAGS:") {
                root_flags = v;
            } else if let Some(v) = line.strip_prefix("REV_FLAGS:") {
                rev_flags = v;
            }
        }

        let pos1_items: Vec<&str> = pos1.split_whitespace().collect();
        assert!(pos1_items.contains(&"demo.frasm"));
        assert!(!pos1_items.contains(&"capture.pcap") && !pos1_items.contains(&"notes.txt"));
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(pos1_items.contains(&sub), "missing '{sub}' in POS1");
        }
        assert_eq!(prefix_up.trim(), "update");
        let update_flag_items: Vec<&str> = after_update.split_whitespace().collect();
        assert_eq!(
            update_flag_items,
            vec!["-h", "--help", "-V", "--version"],
            "update completion should offer only global flags, got: {after_update}"
        );

        let help_items: Vec<&str> = after_help.split_whitespace().collect();
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(help_items.contains(&sub), "missing '{sub}' in AFTER_HELP");
        }
        let root_flag_items: Vec<&str> = root_flags.split_whitespace().collect();
        for flag in ["-o", "--output", "-h", "--help", "-V", "--version"] {
            assert!(
                root_flag_items.contains(&flag),
                "missing '{flag}' in ROOT_FLAGS: {root_flags}"
            );
        }
        let rev_flag_items: Vec<&str> = rev_flags.split_whitespace().collect();
        for flag in [
            "-o",
            "--output",
            "-c",
            "--confidential",
            "-h",
            "--help",
            "-V",
            "--version",
        ] {
            assert!(
                rev_flag_items.contains(&flag),
                "missing '{flag}' in REV_FLAGS: {rev_flags}"
            );
        }
    }

    /// Verifies `frameassembly reverse -c` interactively prompts over a Unix PTY (via `script`)
    /// and writes sanitized `.frasm` output that validates cleanly via `frameassembly show`.
    #[test]
    fn test_reverse_confidential_interactive_pty_roundtrip() {
        let Some(script_exe) = find_host_tool("script") else {
            return;
        };
        let temp = TempDir::new("reverse_confidential_pty");
        let source_path = temp.join("secret.frasm");
        let capture_path = temp.join("secret.pcapng");
        let output_path = temp.join("sanitized.frasm");

        fs::write(
            &source_path,
            "host alpha { ip 10.77.88.10 mac 00:50:56:aa:bb:10 }\n\
             host beta  { ip 10.77.88.20 mac 00:50:56:cc:dd:20 }\n\
             compile {\n\
                 alpha -> beta dns query qname \"private.internal.corp\" comment \"customer-ticket-42\" wait 2ms\n\
                 alpha -> beta http get uri \"/v1/secrets\" hosthdr \"private.internal.corp\" header \"Authorization\" \"Bearer TopSecretToken\" body \"ssn-123-45-6789\"\n\
             }\n",
        )
        .expect("write secret.frasm");

        let compiled = Command::new(cli_bin())
            .args([
                source_path.to_str().unwrap(),
                "-o",
                capture_path.to_str().unwrap(),
            ])
            .output()
            .expect("compile secret.pcapng");
        assert!(
            compiled.status.success(),
            "compile failed: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );

        let mut child = Command::new(&script_exe)
            .args([
                "-qec",
                "\"$BIN_PATH\" reverse -c \"$IN_PCAP\" -o \"$OUT_FRASM\"",
                "/dev/null",
            ])
            .env("BIN_PATH", cli_bin())
            .env("IN_PCAP", &capture_path)
            .env("OUT_FRASM", &output_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn script PTY for reverse -c");
        {
            use std::io::Write as _;
            let mut pty_stdin = child.stdin.take().expect("take PTY stdin");
            pty_stdin
                .write_all(b"y\ny\ny\ny\ny\n")
                .expect("write [Y/n] confirmations");
        }
        let pty_output = child.wait_with_output().expect("wait for PTY reverse -c");
        assert!(
            pty_output.status.success(),
            "PTY reverse -c failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
            pty_output.status,
            String::from_utf8_lossy(&pty_output.stdout),
            String::from_utf8_lossy(&pty_output.stderr)
        );
        let sanitized = fs::read_to_string(&output_path).expect("read sanitized.frasm");
        for leaked in [
            "10.77.88.10",
            "10.77.88.20",
            "00:50:56:aa:bb:10",
            "00:50:56:cc:dd:20",
            "private.internal.corp",
            "TopSecretToken",
            "ssn-123-45-6789",
            "customer-ticket-42",
        ] {
            assert!(
                !sanitized.contains(leaked),
                "sanitized .frasm leaked '{leaked}':\n{sanitized}"
            );
        }

        let show_check = Command::new(cli_bin())
            .args(["show", output_path.to_str().unwrap()])
            .output()
            .expect("validate sanitized.frasm via show");
        assert!(
            show_check.status.success(),
            "sanitized.frasm failed frameassembly show:\n{}\n{}",
            String::from_utf8_lossy(&show_check.stderr),
            sanitized
        );
    }

    /// Verifies hermetic `frameassembly update` execution when already up to date via GitHub
    /// `/releases/latest` redirect and via Crates.io sparse-index NDJSON fallback (ignoring yanked versions).
    #[test]
    fn test_update_e2e_up_to_date_and_crates_sparse_index_fallback() {
        let temp = TempDir::new("e2e_up_to_date");
        let (bin_dir, mock_bin, home_dir) =
            (temp.join("bin"), temp.join("mock_bin"), temp.join("home"));
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        setup_hermetic_mock_bin(&mock_bin);

        let temp_exe = bin_dir.join("frameassembly");
        fs::copy(cli_bin(), &temp_exe).unwrap();
        fs::set_permissions(&temp_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let cur_ver = env!("CARGO_PKG_VERSION");
        let absent_cargo = home_dir.join(".cargo_absent");

        let gh_out = hermetic_update_cmd(&temp_exe, &mock_bin, &home_dir, &absent_cargo)
            .env(
                "MOCK_EFFECTIVE_URL",
                format!("https://github.com/SteveWinschel/FrameAssembly/releases/tag/v{cur_ver}"),
            )
            .output()
            .unwrap();
        assert_eq!(gh_out.status.code(), Some(0));
        let gh_stdout = String::from_utf8_lossy(&gh_out.stdout);
        assert!(gh_stdout.contains(&format!("FrameAssembly {cur_ver} is already up to date.")));

        let ndjson_path = temp.join("sparse_index.ndjson");
        fs::write(
            &ndjson_path,
            format!(
                "{{\"name\":\"frameassembly\",\"vers\":\"3.1.2\",\"yanked\":false}}\n\
                 {{\"name\":\"frameassembly\",\"vers\":\"{cur_ver}\",\"yanked\":false}}\n\
                 {{\"name\":\"frameassembly\",\"vers\":\"99.0.0\",\"yanked\":true}}\n"
            ),
        )
        .unwrap();

        let crates_out = hermetic_update_cmd(&temp_exe, &mock_bin, &home_dir, &absent_cargo)
            .env_remove("MOCK_EFFECTIVE_URL")
            .env("MOCK_CRATES_NDJSON_FILE", &ndjson_path)
            .output()
            .unwrap();
        assert_eq!(crates_out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&crates_out.stdout)
                .contains(&format!("FrameAssembly {cur_ver} is already up to date."))
        );
    }

    /// Verifies Cargo-first update selection (`cargo install --force frameassembly`) when
    /// `cargo`, `rustc >= 1.89.0`, and `cc` are ready, plus atomic de-shadowing when the active
    /// executable resides outside `${CARGO_HOME}/bin`.
    #[test]
    fn test_update_e2e_cargo_first_and_standalone_binary_deshadowing() {
        let temp = TempDir::new("e2e_cargo_first");
        let (local_bin, cargo_home, mock_bin, home_dir) = (
            temp.join("local_bin"),
            temp.join("cargo_home"),
            temp.join("mock_bin"),
            temp.join("home"),
        );
        let cargo_bin = cargo_home.join("bin");
        for d in [&local_bin, &cargo_bin, &home_dir] {
            fs::create_dir_all(d).unwrap();
        }
        setup_hermetic_mock_bin(&mock_bin);

        write_executable_script(
            &mock_bin.join("rustc"),
            "#!/bin/sh\necho \"rustc 1.89.0 (29483883e 2025-08-04)\"\n",
        );
        write_executable_script(&mock_bin.join("cc"), "#!/bin/sh\nexit 0\n");

        let args_log = temp.join("cargo_args.txt");
        let built_template = temp.join("built_template");
        write_executable_script(
            &built_template,
            "#!/bin/sh\necho \"frameassembly 99.0.0\"\n",
        );
        let cargo_built = cargo_bin.join("frameassembly");
        write_executable_script(
            &cargo_bin.join("cargo"),
            &format!(
                "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" > '{}'\ncp '{}' '{}'\nchmod 0755 '{}'\n",
                args_log.display(),
                built_template.display(),
                cargo_built.display(),
                cargo_built.display()
            ),
        );

        let standalone_exe = local_bin.join("frameassembly");
        fs::copy(cli_bin(), &standalone_exe).unwrap();
        fs::set_permissions(&standalone_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let old_ino = fs::metadata(&standalone_exe).unwrap().ino();

        let out = hermetic_update_cmd(&standalone_exe, &mock_bin, &home_dir, &cargo_home)
            .env(
                "MOCK_EFFECTIVE_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            fs::read_to_string(&args_log).unwrap().trim(),
            "install --locked --force --version 99.0.0 frameassembly"
        );

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Synchronized active binary"));
        assert!(stdout.contains("Successfully updated frameassembly to v99.0.0 via Cargo."));
        assert_ne!(fs::metadata(&standalone_exe).unwrap().ino(), old_ino);

        let ver_out = Command::new(&standalone_exe)
            .arg("version")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ver_out.stdout).trim(),
            "frameassembly 99.0.0"
        );

        // Failed Cargo install falls back to verified prebuilt GitHub Release binary (failing closed when sums/archive are absent)
        write_executable_script(
            &cargo_bin.join("cargo"),
            "#!/bin/sh\necho \"error: could not find frameassembly 99.0.0\" >&2\nexit 101\n",
        );
        let standalone_exe2 = local_bin.join("frameassembly_fail_cargo");
        fs::copy(cli_bin(), &standalone_exe2).unwrap();
        fs::set_permissions(&standalone_exe2, fs::Permissions::from_mode(0o755)).unwrap();
        let fail_out = hermetic_update_cmd(&standalone_exe2, &mock_bin, &home_dir, &cargo_home)
            .env(
                "MOCK_EFFECTIVE_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .output()
            .unwrap();
        assert_eq!(fail_out.status.code(), Some(1));
        let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
        assert!(
            fail_stderr.contains("falling back to verified prebuilt GitHub Release binary"),
            "expected prebuilt fallback notice on Cargo failure, got:\n{fail_stderr}"
        );
    }

    /// Verifies headless prebuilt-release fallback in `frameassembly update`, asserting fail-closed
    /// `sha2::Sha256` rejection on tampered checksums and atomic self-replacement of the running
    /// binary plus refresh of existing shell completions when checksums match.
    #[cfg(all(
        any(target_os = "linux", target_os = "macos"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn test_update_e2e_prebuilt_sha256_fail_closed_and_running_self_replacement() {
        let Some(tar_exe) = find_host_tool("tar") else {
            return;
        };
        let archive_name = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "frameassembly-linux-x64.tar.gz",
            ("linux", "aarch64") => "frameassembly-linux-arm64.tar.gz",
            ("macos", "x86_64") => "frameassembly-macos-x64.tar.gz",
            ("macos", "aarch64") => "frameassembly-macos-arm64.tar.gz",
            _ => unreachable!("guarded by cfg"),
        };

        let temp = TempDir::new("e2e_prebuilt_swap");
        let (bin_dir, mock_bin, home_dir, bundle_src) = (
            temp.join("bin"),
            temp.join("mock_bin"),
            temp.join("home"),
            temp.join("bundle_src"),
        );
        for d in [&bin_dir, &home_dir, &bundle_src] {
            fs::create_dir_all(d).unwrap();
        }
        setup_hermetic_mock_bin(&mock_bin);

        write_executable_script(
            &bundle_src.join("frameassembly"),
            "#!/bin/sh\necho \"frameassembly 99.0.0\"\n",
        );
        let refreshed_bash_comp = "# refreshed frameassembly bash completion v99.0.0\n";
        fs::write(bundle_src.join("frameassembly.bash"), refreshed_bash_comp).unwrap();

        let archive_path = temp.join(archive_name);
        let tar_st = Command::new(tar_exe)
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&bundle_src)
            .args(["frameassembly", "frameassembly.bash"])
            .status()
            .unwrap();
        assert!(tar_st.success());

        let existing_bash_dest =
            home_dir.join(".local/share/bash-completion/completions/frameassembly");
        fs::create_dir_all(existing_bash_dest.parent().unwrap()).unwrap();
        fs::write(&existing_bash_dest, "# stale bash completion\n").unwrap();
        let absent_fish_dest = home_dir.join(".config/fish/completions/frameassembly.fish");

        let running_exe = bin_dir.join("frameassembly");
        fs::copy(cli_bin(), &running_exe).unwrap();
        fs::set_permissions(&running_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let orig_ino = fs::metadata(&running_exe).unwrap().ino();
        let absent_cargo = home_dir.join(".cargo_absent");
        let sums_path = temp.join("SHA256SUMS.txt");

        // 1. Tampered SHA256SUMS.txt -> fail closed before extraction
        fs::write(&sums_path, format!("{}  {archive_name}\n", "f".repeat(64))).unwrap();
        let bad_out = hermetic_update_cmd(&running_exe, &mock_bin, &home_dir, &absent_cargo)
            .env(
                "MOCK_EFFECTIVE_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .env("MOCK_SUMS_FILE", &sums_path)
            .env("MOCK_ARCHIVE_FILE", &archive_path)
            .output()
            .unwrap();
        assert_eq!(bad_out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&bad_out.stderr).contains("SHA-256 verification failed"));
        assert_eq!(fs::metadata(&running_exe).unwrap().ino(), orig_ino);
        assert_eq!(
            fs::read_to_string(&existing_bash_dest).unwrap(),
            "# stale bash completion\n"
        );

        // 2. Valid SHA256SUMS.txt -> atomic running self-replace + refresh existing Bash completion
        let valid_hash = compute_file_sha256_hex(&archive_path);
        fs::write(&sums_path, format!("{valid_hash}  *{archive_name}\n")).unwrap();
        let ok_out = hermetic_update_cmd(&running_exe, &mock_bin, &home_dir, &absent_cargo)
            .env(
                "MOCK_EFFECTIVE_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .env("MOCK_SUMS_FILE", &sums_path)
            .env("MOCK_ARCHIVE_FILE", &archive_path)
            .output()
            .unwrap();
        assert_eq!(ok_out.status.code(), Some(0));

        let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(ok_stdout.contains("Verified SHA-256 checksum"));
        assert!(ok_stdout.contains("Successfully updated frameassembly to v99.0.0"));
        assert_ne!(fs::metadata(&running_exe).unwrap().ino(), orig_ino);
        assert_eq!(
            fs::read_to_string(&existing_bash_dest).unwrap(),
            refreshed_bash_comp
        );
        assert!(!absent_fish_dest.exists());

        let ver_after = Command::new(&running_exe).arg("version").output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ver_after.stdout).trim(),
            "frameassembly 99.0.0"
        );
    }
}

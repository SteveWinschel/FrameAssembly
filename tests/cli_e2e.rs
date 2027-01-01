//! End-to-end subprocess CLI integration suite for `frameassembly` (`CARGO_BIN_EXE_frameassembly`),
//! shell completions, `install.sh`, and hermetic `frameassembly update` self-replacement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "end-to-end CLI test assertions"
)]

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical four action subcommands exposed by FrameAssembly.
const EXPECTED_SUBCOMMANDS: [&str; 4] = ["new", "show", "reverse", "update"];

/// Monotonic atomic counter ensuring unique temporary file and directory names across tests.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory created under `std::env::temp_dir()` and removed on drop.
struct TempDir {
    /// Absolute path to the temporary directory.
    path: PathBuf,
}

impl TempDir {
    /// Creates a new uniquely named directory under `std::env::temp_dir()`.
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "frasm_cli_e2e_{prefix}_{}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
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

/// Returns the compiled `frameassembly` binary path injected by Cargo.
fn cli_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_frameassembly"))
}

/// Returns the workspace root directory injected by Cargo.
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
        .expect("execute frameassembly CLI")
}

/// Verifies default root compile, positional `[OUTPUT]`, `-o`/`--output`, `conflicts_with`,
/// the 3 action subcommands (`show`, `reverse`, `update`), built-in `-h`/`--help` and
/// `-V`/`--version`, disabled `help`/`version` subcommands, and safety guards.
#[test]
fn test_cli_default_compile_subcommands_flags_and_guards() {
    let temp = TempDir::new("cli_forward");
    let frasm_path = temp.join("example.frasm");
    let default_pcap_path = temp.join("example.pcap");
    let sample_frasm = "\
host client { ip 10.0.0.1 mac 00:11:22:33:44:01 }
host server { ip 10.0.0.2 mac 00:11:22:33:44:02 }
capture {
    client -> server icmp echorequest id 10 seq 1 wait 5ms
    client <- server icmp echoreply id 10 seq 1 wait 5ms
}
";
    fs::write(&frasm_path, sample_frasm).expect("write example.frasm");

    let output = run_frameassembly(&[frasm_path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let default_stdout = String::from_utf8_lossy(&output.stdout);
    assert!(default_stdout.contains("Wrote ") && default_stdout.contains("classic pcap)"));
    let pcap_bytes = fs::read(&default_pcap_path).expect("read example.pcap");
    assert!(pcap_bytes.len() > 24);
    assert!(
        pcap_bytes[0..4] == [0xd4, 0xc3, 0xb2, 0xa1]
            || pcap_bytes[0..4] == [0xa1, 0xb2, 0xc3, 0xd4]
    );

    let custom_pcap = temp.join("custom_out.pcap");
    let custom_pcapng = temp.join("custom_out.pcapng");
    let out_pos = run_frameassembly(&[frasm_path.to_str().unwrap(), custom_pcap.to_str().unwrap()]);
    assert!(out_pos.status.success());
    assert_eq!(fs::read(&custom_pcap).unwrap(), pcap_bytes);

    let out_ng = run_frameassembly(&[
        frasm_path.to_str().unwrap(),
        "-o",
        custom_pcapng.to_str().unwrap(),
    ]);
    assert!(out_ng.status.success());
    assert_eq!(
        &fs::read(&custom_pcapng).unwrap()[0..4],
        &[0x0A, 0x0D, 0x0D, 0x0A]
    );

    let conflict = run_frameassembly(&[
        frasm_path.to_str().unwrap(),
        custom_pcap.to_str().unwrap(),
        "-o",
        custom_pcapng.to_str().unwrap(),
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    let ver = env!("CARGO_PKG_VERSION");
    for (ver_args, expected_ver) in [
        (["-V"].as_slice(), format!("frameassembly {ver}")),
        (["--version"].as_slice(), format!("frameassembly {ver}")),
        (
            ["reverse", "-V"].as_slice(),
            format!("frameassembly-reverse {ver}"),
        ),
        (
            ["show", "--version"].as_slice(),
            format!("frameassembly-show {ver}"),
        ),
        (
            ["update", "-V"].as_slice(),
            format!("frameassembly-update {ver}"),
        ),
    ] {
        let ver_out = run_frameassembly(ver_args);
        assert!(ver_out.status.success(), "{ver_args:?}");
        assert_eq!(
            String::from_utf8_lossy(&ver_out.stdout).trim(),
            expected_ver
        );
    }

    for help_arg in ["-h", "--help"] {
        let help_out = run_frameassembly(&[help_arg]);
        assert!(help_out.status.success());
        let text = String::from_utf8_lossy(&help_out.stdout);
        for item in EXPECTED_SUBCOMMANDS {
            assert!(text.contains(item), "missing '{item}' in:\n{text}");
        }
        assert!(text.contains("<INPUT.frasm>") && text.contains("[OUTPUT.pcap]"));
        assert!(text.contains("-o") && text.contains("--output"));
        assert!(text.contains("Documentation: https://frameassembly-lang.dev/learn"));
        assert!(!text.contains("stdin") && !text.contains("stdout"));
    }

    for removed_sub in ["version", "help"] {
        let out = run_frameassembly(&[removed_sub]);
        assert!(
            !out.status.success(),
            "removed subcommand '{removed_sub}' must not succeed as a subcommand"
        );
    }

    let bare_pcap = run_frameassembly(&[default_pcap_path.to_str().unwrap()]);
    assert!(!bare_pcap.status.success());
    assert!(String::from_utf8_lossy(&bare_pcap.stderr).contains("frameassembly reverse"));

    let protected_frasm = temp.join("protected.frasm");
    fs::write(&protected_frasm, sample_frasm).unwrap();
    let bad_out = run_frameassembly(&[
        frasm_path.to_str().unwrap(),
        protected_frasm.to_str().unwrap(),
    ]);
    assert!(!bad_out.status.success());
    assert_eq!(fs::read_to_string(&protected_frasm).unwrap(), sample_frasm);
}

/// Verifies `reverse` default stem, positional output, `-o`/`--output`, byte-exact recompile,
/// and overwrite guards (`.pcap`/`.pcapng`/`in == out`).
#[test]
fn test_cli_reverse_roundtrip_and_guards() {
    let temp = TempDir::new("cli_reverse");
    let seed = temp.join("seed.frasm");
    let example_pcap = temp.join("example.pcap");
    let expected_frasm = temp.join("example.frasm");
    let flag_frasm = temp.join("flag.frasm");
    let recompiled = temp.join("recompiled.pcap");

    fs::write(
        &seed,
        "host h1 { ip 192.168.1.10 mac 00:1c:73:11:22:01 }\n\
         host h2 { ip 192.168.1.20 mac 00:1c:73:11:22:02 }\n\
         capture {\n\
             h1 -> h2 dns query txid 0x2a3b qname \"example.org\" qtype \"a\" wait 10ms\n\
             h1 <- h2 dns response txid 0x2a3b qname \"example.org\" qtype \"a\" rdata \"93.184.216.34\" wait 5ms\n\
         }\n",
    )
    .unwrap();
    assert!(
        run_frameassembly(&[seed.to_str().unwrap(), example_pcap.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        run_frameassembly(&["reverse", example_pcap.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        run_frameassembly(&[
            "reverse",
            example_pcap.to_str().unwrap(),
            "-o",
            flag_frasm.to_str().unwrap()
        ])
        .status
        .success()
    );
    assert_eq!(
        fs::read_to_string(&expected_frasm).unwrap(),
        fs::read_to_string(&flag_frasm).unwrap()
    );

    assert!(
        run_frameassembly(&[
            expected_frasm.to_str().unwrap(),
            recompiled.to_str().unwrap()
        ])
        .status
        .success()
    );
    assert_eq!(
        fs::read(&example_pcap).unwrap(),
        fs::read(&recompiled).unwrap()
    );

    let conflict = run_frameassembly(&[
        "reverse",
        example_pcap.to_str().unwrap(),
        expected_frasm.to_str().unwrap(),
        "-o",
        flag_frasm.to_str().unwrap(),
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    let blocked_pcap = temp.join("blocked.pcap");
    assert!(
        !run_frameassembly(&[
            "reverse",
            example_pcap.to_str().unwrap(),
            "-o",
            blocked_pcap.to_str().unwrap()
        ])
        .status
        .success()
    );
    assert!(!blocked_pcap.exists());
    assert!(
        !run_frameassembly(&[
            "reverse",
            example_pcap.to_str().unwrap(),
            example_pcap.to_str().unwrap()
        ])
        .status
        .success()
    );
}

/// Verifies `show` prints a packet ladder without creating a `.pcap` and exits `0` on `BrokenPipe`.
#[test]
fn test_cli_show_and_broken_pipe() {
    let temp = TempDir::new("cli_show");
    let frasm_path = temp.join("large_ladder.frasm");
    fs::write(
        &frasm_path,
        "host cli { ip 192.0.2.10 mac 00:11:22:33:44:01 }\n\
         host srv { ip 192.0.2.20 mac 00:11:22:33:44:02 }\n\
         capture {\n\
             iterations 4000 {\n\
                 cli -> srv http get uri \"/api/v1/healthcheck/status\" hosthdr \"api.example.test\" wait 1ms\n\
             }\n\
         }\n",
    )
    .unwrap();

    let mut child = Command::new(cli_bin())
        .args(["show", frasm_path.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn show");
    let mut head = [0u8; 32];
    {
        let mut out_pipe = child.stdout.take().expect("take stdout");
        out_pipe.read_exact(&mut head).expect("read head");
    }
    let finished = child.wait_with_output().expect("wait show");
    assert_eq!(finished.status.code(), Some(0));
    assert!(finished.stderr.is_empty());
    assert!(!temp.join("large_ladder.pcap").exists());
}

/// Verifies `reverse -c` / `--confidential` fails fast without a TTY and `update` rejects flags.
#[test]
fn test_confidential_non_tty_and_update_zero_flag() {
    let temp = TempDir::new("conf_no_tty");
    let seed = temp.join("seed.frasm");
    let cap = temp.join("cap.pcap");
    let out = temp.join("out.frasm");
    fs::write(
        &seed,
        "host h1 { ip 10.20.30.40 mac 00:50:56:11:22:33 }\n\
         host h2 { ip 10.20.30.50 mac 00:50:56:44:55:66 }\n\
         capture { h1 -> h2 dns query qname \"internal.corp\" }\n",
    )
    .unwrap();
    assert!(
        run_frameassembly(&[seed.to_str().unwrap(), "-o", cap.to_str().unwrap()])
            .status
            .success()
    );

    for flag in ["-c", "--confidential"] {
        let res = run_frameassembly(&[
            "reverse",
            flag,
            cap.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ]);
        assert!(!res.status.success());
        assert!(
            String::from_utf8_lossy(&res.stderr)
                .to_ascii_lowercase()
                .contains("tty")
        );
        assert!(!out.exists());
    }

    for bad in ["--force", "--check", "extra"] {
        assert_eq!(run_frameassembly(&["update", bad]).status.code(), Some(2));
    }
}

/// Verifies all 4 shell completion scripts cover the 3 subcommands, flags, and file extensions,
/// with zero legacy `.fasm`, zero `version`/`help` subcommand entries, and zero `-` stdio entries.
#[test]
fn test_all_four_shell_completion_scripts() {
    let completions_dir = repo_root().join("contrib/completions");
    for name in [
        "frameassembly.bash",
        "_frameassembly",
        "frameassembly.fish",
        "frameassembly.ps1",
    ] {
        let text = fs::read_to_string(completions_dir.join(name)).expect("read completion");
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(text.contains(sub), "{name} missing '{sub}'");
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
            assert!(text.contains(flag), "{name} missing '{flag}'");
        }
        assert!(text.contains(".frasm") && text.contains(".pcap") && text.contains(".pcapng"));
        assert!(!text.contains(".fasm") && !text.contains("stdin") && !text.contains("stdout"));
    }
}

/// Verifies `> 100,000`-frame streaming `compile -> reverse -> show` (plus `BrokenPipe`).
#[test]
fn test_v4_streaming_120k_compile_reverse_show_and_broken_pipe() {
    let temp = TempDir::new("stream_120k");
    let frasm_in = temp.join("big.frasm");
    let cap_out = temp.join("big.pcapng");
    let rev_out = temp.join("big_rev.frasm");
    fs::write(
        &frasm_in,
        "host c { ipv4 10.50.0.1 mac 00:11:22:33:44:01 }\n\
         host s { ipv4 10.50.0.2 mac 00:11:22:33:44:02 }\n\
         capture {\n\
             iterations 120000 {\n\
                 c -> s icmp echorequest wait 1ms\n\
             }\n\
         }\n",
    )
    .unwrap();

    let comp = Command::new(cli_bin())
        .args([frasm_in.to_str().unwrap(), "-o", cap_out.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .output()
        .expect("compile 120k");
    assert_eq!(
        comp.status.code(),
        Some(0),
        "120k compile failed: {}",
        String::from_utf8_lossy(&comp.stderr)
    );
    assert!(cap_out.is_file());

    let rev = Command::new(cli_bin())
        .args([
            "reverse",
            cap_out.to_str().unwrap(),
            "-o",
            rev_out.to_str().unwrap(),
        ])
        .env("NO_COLOR", "1")
        .output()
        .expect("reverse 120k");
    assert_eq!(
        rev.status.code(),
        Some(0),
        "120k reverse failed: {}",
        String::from_utf8_lossy(&rev.stderr)
    );
    let rev_text = fs::read_to_string(&rev_out).unwrap();
    let stmt_count = rev_text.lines().filter(|l| l.contains(" -> ")).count();
    assert_eq!(stmt_count, 120_000);

    // Streaming `show` handles `BrokenPipe` cleanly with exit code 0.
    let mut child = Command::new(cli_bin())
        .args(["show", cap_out.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn show 120k");
    let mut head = [0u8; 32];
    {
        let mut out_pipe = child.stdout.take().expect("take stdout");
        out_pipe.read_exact(&mut head).expect("read head");
    }
    let finished = child.wait_with_output().expect("wait show 120k");
    assert_eq!(finished.status.code(), Some(0));
}

/// Verifies mid-stream `mtu` errors leave no partial file and preserve pre-existing outputs,
/// and validates `--key` / `--save-key` CLI flag guards.
#[test]
fn test_v4_midstream_mtu_cleanup_and_keyfile_cli_guards() {
    let temp = TempDir::new("cleanup_keys");
    let bad_src = temp.join("mid_err.frasm");
    fs::write(
        &bad_src,
        "config { mtu 68 }\n\
         host c { ipv4 10.0.0.1 }\n\
         host s { ipv4 10.0.0.2 }\n\
         capture {\n\
             c -> s udp payload \"ok\"\n\
             c -> s udp payload \"01234567890123456789012345678901234567890123456789\"\n\
         }\n",
    )
    .unwrap();

    // New output path must not exist after mid-stream failure.
    let new_out = temp.join("partial.pcapng");
    let fail1 = Command::new(cli_bin())
        .args([bad_src.to_str().unwrap(), "-o", new_out.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_ne!(fail1.status.code(), Some(0));
    assert!(!new_out.exists(), "partial output file must be cleaned up");

    // Pre-existing output path must stay intact byte-for-byte after mid-stream failure.
    let existing = temp.join("keep.pcapng");
    fs::write(&existing, b"KEEP-ME-INTACT").unwrap();
    let fail2 = Command::new(cli_bin())
        .args([bad_src.to_str().unwrap(), "-o", existing.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_ne!(fail2.status.code(), Some(0));
    assert_eq!(fs::read(&existing).unwrap(), b"KEEP-ME-INTACT");

    // `--key` and `--save-key` require `-c` and are mutually exclusive.
    let cap = temp.join("in.pcapng");
    let key_a = temp.join("a.key");
    let key_b = temp.join("b.key");
    fs::write(&cap, b"").unwrap();
    assert_ne!(
        Command::new(cli_bin())
            .args([
                "reverse",
                "--key",
                key_a.to_str().unwrap(),
                cap.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_ne!(
        Command::new(cli_bin())
            .args([
                "reverse",
                "-c",
                "--key",
                key_a.to_str().unwrap(),
                "--save-key",
                key_b.to_str().unwrap(),
                cap.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    // `--save-key` refuses `.pcap`/`.frasm` paths and non-TTY `-c`.
    let bad_key = temp.join("bad.frasm");
    let refused = Command::new(cli_bin())
        .args([
            "reverse",
            "-c",
            "--save-key",
            bad_key.to_str().unwrap(),
            cap.to_str().unwrap(),
        ])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_ne!(refused.status.code(), Some(0));
}

/// Verifies `frameassembly show stdlib/tcp.frasm` validates standalone libraries cleanly while
/// `frameassembly stdlib/tcp.frasm -o <tmp.pcap>` still rejects missing `capture { ... }`.
#[test]
fn test_cli_stdlib_library_show_and_compile_guard() {
    let stdlib_tcp = repo_root().join("stdlib/tcp.frasm");
    let show_out = run_frameassembly(&["show", stdlib_tcp.to_str().unwrap()]);
    assert_eq!(
        show_out.status.code(),
        Some(0),
        "show stdlib/tcp.frasm failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        show_stdout.contains("Validated library") && show_stdout.contains("4 flow(s)"),
        "unexpected show output for stdlib/tcp.frasm: {show_stdout}"
    );

    let temp = TempDir::new("stdlib_compile_guard");
    let out_pcap = temp.join("should_not_exist.pcap");
    let comp_out = run_frameassembly(&[
        stdlib_tcp.to_str().unwrap(),
        "-o",
        out_pcap.to_str().unwrap(),
    ]);
    assert_ne!(comp_out.status.code(), Some(0));
    assert!(!out_pcap.exists());
}

/// Verifies `frameassembly new`, dotted-stem & implicit extension resolution, fail-closed
/// ambiguity errors on `show`/`reverse`, and widened `show` ladder columns (`12`/`45`/118 dashes).
#[test]
fn test_cli_new_implicit_extensions_and_widened_show_ladder() {
    let temp = TempDir::new("new_implicit");
    let demo_stem = temp.join("demo");
    let demo_frasm = temp.join("demo.frasm");
    let demo_pcap = temp.join("demo.pcap");
    let dotted_stem = temp.join("tls1.3");
    let dotted_frasm = temp.join("tls1.3.frasm");

    let new_ok = run_frameassembly(&["new", demo_stem.to_str().unwrap()]);
    assert!(
        new_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&new_ok.stderr)
    );
    let tmpl = fs::read_to_string(&demo_frasm).unwrap();
    assert!(tmpl.contains("// Documentation: https://frameassembly-lang.dev/learn"));
    assert!(tmpl.contains("mtu 1500") && tmpl.contains("srcport 49152"));
    assert!(tmpl.contains("capture {\n}"));
    // Refuses overwrite and rejects `.pcap`/`.pcapng`.
    assert!(
        !run_frameassembly(&["new", demo_stem.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        !run_frameassembly(&["new", temp.join("bad.pcap").to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        run_frameassembly(&["new", dotted_stem.to_str().unwrap()])
            .status
            .success()
    );
    assert!(dotted_frasm.is_file());

    // Populate demo.frasm with IPv6 hosts so widened `Source -> Destination` stays aligned.
    fs::write(
        &demo_frasm,
        "host c { ipv6 2001:db8::1 }\nhost s { ipv6 2001:db8::2 }\ncapture { c -> s icmp wait 12ms }\n",
    )
    .unwrap();
    let show_out = run_frameassembly(&["show", demo_stem.to_str().unwrap()]);
    assert!(
        show_out.status.success(),
        "{}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let ladder = String::from_utf8_lossy(&show_out.stdout);
    let divider = "-".repeat(118);
    assert!(
        ladder.contains(&divider),
        "expected 118-dash divider in:\n{ladder}"
    );
    assert!(ladder.contains("Time (ms)   ") && ladder.contains("Source -> Destination"));

    // Implicit compile output extension and reverse input/output extensions.
    let comp = run_frameassembly(&[demo_stem.to_str().unwrap()]);
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );
    assert!(demo_pcap.is_file());
    let rev_out_stem = temp.join("demo_rev");
    let rev = run_frameassembly(&[
        "reverse",
        demo_stem.to_str().unwrap(),
        rev_out_stem.to_str().unwrap(),
    ]);
    assert!(
        rev.status.success(),
        "{}",
        String::from_utf8_lossy(&rev.stderr)
    );
    assert!(temp.join("demo_rev.frasm").is_file());

    // Ambiguous stem (`dup.pcap` + `dup.pcapng`) fails closed listing both files.
    let dup_stem = temp.join("dup");
    fs::write(temp.join("dup.pcap"), b"").unwrap();
    fs::write(temp.join("dup.pcapng"), b"").unwrap();
    for args in [
        ["show", dup_stem.to_str().unwrap()].as_slice(),
        ["reverse", dup_stem.to_str().unwrap()].as_slice(),
    ] {
        let amb = run_frameassembly(args);
        assert!(!amb.status.success());
        let stderr = String::from_utf8_lossy(&amb.stderr);
        assert!(
            stderr.contains("dup.pcap") && stderr.contains("dup.pcapng"),
            "expected both conflicting files in error for {args:?}, got:\n{stderr}"
        );
    }
}

/// Unix-specific tests for `install.sh`, Bash completion `COMPREPLY`, and hermetic `update`.
#[cfg(unix)]
mod unix_tests {
    use super::{EXPECTED_SUBCOMMANDS, TempDir, cli_bin, repo_root};
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// Writes an executable POSIX shell script with mode `0755`.
    fn write_exec(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Finds an executable utility in `PATH`, `/usr/bin`, or `/bin`.
    fn find_tool(name: &str) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        dirs.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
        dirs.into_iter()
            .map(|d| d.join(name))
            .find(|c| c.is_file() && c.metadata().is_ok_and(|m| m.mode() & 0o111 != 0))
    }

    /// Verifies `sh -n install.sh` and `sh install.sh --help` reflect the slimmed installer.
    #[test]
    fn test_install_sh_syntax_and_help() {
        let install_sh = repo_root().join("install.sh");
        assert!(
            Command::new("sh")
                .args(["-n"])
                .arg(&install_sh)
                .status()
                .unwrap()
                .success()
        );
        let help = Command::new("sh")
            .arg(&install_sh)
            .arg("--help")
            .output()
            .unwrap();
        assert_eq!(help.status.code(), Some(0));
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(
            text.contains("--version") && text.contains("--install-dir") && text.contains("--help")
        );
        assert!(
            !text.contains("--offline")
                && !text.contains("--dry-run")
                && !text.contains("--no-completions")
        );
    }

    /// Verifies `bash -n` and live `COMPREPLY` for the 3-subcommand Bash completion script.
    #[test]
    fn test_bash_completion_live() {
        let Some(bash_exe) = find_tool("bash") else {
            return;
        };
        let bash_comp = repo_root().join("contrib/completions/frameassembly.bash");
        assert!(
            Command::new(&bash_exe)
                .arg("-n")
                .arg(&bash_comp)
                .status()
                .unwrap()
                .success()
        );
        let temp = TempDir::new("bash_comp");
        fs::write(
            temp.join("demo.frasm"),
            "host a { ip 10.0.0.1 }\ncapture {}\n",
        )
        .unwrap();
        let out = Command::new(&bash_exe)
            .args([
                "-c",
                "set -eu; source \"$1\"; COMP_WORDS=(frameassembly \"\"); COMP_CWORD=1; _frameassembly; printf 'POS1:%s\\n' \"${COMPREPLY[*]}\"",
                "bash",
            ])
            .arg(&bash_comp)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout_text = String::from_utf8_lossy(&out.stdout);
        let items: Vec<&str> = stdout_text
            .trim()
            .strip_prefix("POS1:")
            .unwrap_or("")
            .split_whitespace()
            .collect();
        assert!(items.contains(&"demo.frasm"));
        for sub in EXPECTED_SUBCOMMANDS {
            assert!(items.contains(&sub), "missing '{sub}'");
        }
        assert!(!items.contains(&"version") && !items.contains(&"help"));

        // Verify `--key` and `--save-key` skip their filename argument in Bash positional counting.
        fs::write(temp.join("cap.pcap"), b"").unwrap();
        let key_out = Command::new(&bash_exe)
            .args([
                "-c",
                "set -eu; source \"$1\"; COMP_WORDS=(frameassembly reverse -c --key secret.key \"\"); COMP_CWORD=5; _frameassembly; printf 'REV:%s\\n' \"${COMPREPLY[*]}\"",
                "bash",
            ])
            .arg(&bash_comp)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(key_out.status.success());
        let rev_text = String::from_utf8_lossy(&key_out.stdout);
        assert!(
            rev_text.contains("cap.pcap"),
            "expected cap.pcap after --key secret.key, got: {rev_text}"
        );
        let save_out = Command::new(&bash_exe)
            .args([
                "-c",
                "set -eu; source \"$1\"; COMP_WORDS=(frameassembly reverse -c --save-key out.key \"\"); COMP_CWORD=5; _frameassembly; printf 'SAVE:%s\\n' \"${COMPREPLY[*]}\"",
                "bash",
            ])
            .arg(&bash_comp)
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(save_out.status.success());
        let save_text = String::from_utf8_lossy(&save_out.stdout);
        assert!(
            save_text.contains("cap.pcap"),
            "expected cap.pcap after --save-key out.key, got: {save_text}"
        );
    }

    /// Verifies hermetic `frameassembly update` rejects tampered checksums and atomically replaces on match.
    #[test]
    fn test_update_hermetic_prebuilt_swap() {
        let Some(tar_exe) = find_tool("tar") else {
            return;
        };
        let archive_name = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => "frameassembly-linux-x64.tar.gz",
            ("linux", "aarch64") => "frameassembly-linux-arm64.tar.gz",
            ("macos", "x86_64") => "frameassembly-macos-x64.tar.gz",
            ("macos", "aarch64") => "frameassembly-macos-arm64.tar.gz",
            _ => return,
        };
        let temp = TempDir::new("update_e2e");
        let (bin_dir, mock_bin, home_dir, src_dir) = (
            temp.join("bin"),
            temp.join("mock_bin"),
            temp.join("home"),
            temp.join("src"),
        );
        for d in [&bin_dir, &mock_bin, &home_dir, &src_dir] {
            fs::create_dir_all(d).unwrap();
        }
        for tool in ["cp", "chmod", "tar", "gzip"] {
            if let Some(src) = find_tool(tool) {
                symlink(&src, mock_bin.join(tool)).unwrap();
            }
        }
        write_exec(
            &mock_bin.join("curl"),
            "#!/bin/sh\nset -eu\nout=\"\"; wo=\"\"; url=\"\"\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2 ;; -w) wo=\"$2\"; shift 2 ;; --proto|--connect-timeout|--max-time) shift 2 ;; --tlsv1.2|-fsSL|-fsSLI) shift ;; https://*) url=\"$1\"; shift ;; *) shift ;; esac; done\nif [ -n \"$wo\" ]; then printf '%s\\n' \"$MOCK_URL\"; exit 0; fi\ncase \"$url\" in */SHA256SUMS.txt) cp \"$MOCK_SUMS\" \"$out\" ;; *.tar.gz) cp \"$MOCK_ARC\" \"$out\" ;; *) exit 22 ;; esac\n",
        );
        write_exec(
            &src_dir.join("frameassembly"),
            "#!/bin/sh\necho 'frameassembly 99.0.0'\n",
        );
        let arc_path = temp.join(archive_name);
        assert!(
            Command::new(tar_exe)
                .arg("-czf")
                .arg(&arc_path)
                .arg("-C")
                .arg(&src_dir)
                .arg("frameassembly")
                .status()
                .unwrap()
                .success()
        );
        let exe = bin_dir.join("frameassembly");
        fs::copy(cli_bin(), &exe).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let orig_ino = fs::metadata(&exe).unwrap().ino();
        let sums = temp.join("SHA256SUMS.txt");

        fs::write(&sums, format!("{}  {archive_name}\n", "f".repeat(64))).unwrap();
        let bad = Command::new(&exe)
            .arg("update")
            .env("PATH", &mock_bin)
            .env("HOME", &home_dir)
            .env("CARGO_HOME", home_dir.join(".no_cargo"))
            .env(
                "MOCK_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .env("MOCK_SUMS", &sums)
            .env("MOCK_ARC", &arc_path)
            .output()
            .unwrap();
        assert_eq!(bad.status.code(), Some(1));
        assert_eq!(fs::metadata(&exe).unwrap().ino(), orig_ino);

        let mut hex = String::with_capacity(64);
        for b in Sha256::digest(fs::read(&arc_path).unwrap()) {
            let _ = write!(hex, "{b:02x}");
        }
        fs::write(&sums, format!("{hex}  {archive_name}\n")).unwrap();
        let ok = Command::new(&exe)
            .arg("update")
            .env("PATH", &mock_bin)
            .env("HOME", &home_dir)
            .env("CARGO_HOME", home_dir.join(".no_cargo"))
            .env(
                "MOCK_URL",
                "https://github.com/SteveWinschel/FrameAssembly/releases/tag/v99.0.0",
            )
            .env("MOCK_SUMS", &sums)
            .env("MOCK_ARC", &arc_path)
            .output()
            .unwrap();
        assert_eq!(
            ok.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_ne!(fs::metadata(&exe).unwrap().ino(), orig_ino);
        let ver = Command::new(&exe).arg("--version").output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&ver.stdout).trim(),
            "frameassembly 99.0.0"
        );
    }
}

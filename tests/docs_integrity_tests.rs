//! Documentation integrity gate for FrameAssembly's human-facing and agent-facing Markdown.
//!
//! Network engineers read `README.md` (with the full guides hosted at
//! https://frameassembly-lang.dev/docs), while AI agents read `AGENTS.md`, `CLAUDE.md`,
//! `.github/copilot-instructions.md`, and `llms.txt`. This suite keeps both audiences safe from
//! stale documentation by enforcing three core invariants:
//! 1. **No training metadata in human docs**: the corpus-only `// PROMPT:`, `// TOKENS:`, and
//!    `// INSTRUCTION:` header comments never appear in `README.md`.
//! 2. **MIME, Linguist & manifest hygiene**: the `.frasm` MIME XML, GitHub Linguist samples, and
//!    `Cargo.toml` metadata stay consistent with FrameAssembly v3.4.2 strict-lowercase syntax.
//! 3. **Four-Way Ecosystem Version Lockstep (`3.4.2`)**: `Cargo.toml`, `src/lib.rs`, `llms.txt`,
//!    `llms-full.txt`, `frameassembly-wasm`, `frameassembly-vscode`, `install.sh`, `install.ps1`,
//!    `CITATION.cff`, and `codemeta.json` remain synchronized on `3.4.2`.

use std::fs;
use std::path::PathBuf;

/// Verifies that corpus-only training headers never leak into human-facing documentation.
#[test]
fn test_human_docs_have_no_training_metadata_comments() {
    let files = [PathBuf::from("README.md")];

    let mut leaks = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("Failed to read Markdown file");
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if ["// PROMPT:", "// TOKENS:", "// INSTRUCTION:"]
                .iter()
                .any(|marker| trimmed.starts_with(marker))
            {
                leaks.push(format!("{}:{}", file.display(), idx + 1));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "Training metadata comments found in human-facing docs:\n{}",
        leaks.join("\n")
    );
}

/// Verifies `contrib/mime/text-vnd.frameassembly.xml` XML schema (`<mime-info>` root), `<magic>`
/// lexer token validity, live `update-mime-database` + `gio info` classification (including
/// `> 600` byte comment headers, MAC-only L2 hosts, and zero false positives on ordinary text),
/// `languages.yml` schema, `heuristics.yml` disambiguation, and `contrib/linguist/samples/*.frasm`.
#[test]
fn test_fasm_mime_xml_and_linguist_samples() {
    let xml_path = "contrib/mime/text-vnd.frameassembly.xml";
    let xml_text = fs::read_to_string(xml_path).expect("Missing MIME XML file");
    assert!(
        xml_text.contains("<mime-info ")
            && xml_text.contains("type=\"text/vnd.frameassembly\"")
            && xml_text.contains("pattern=\"*.frasm\""),
        "MIME XML must wrap <mime-type type=\"text/vnd.frameassembly\"> inside <mime-info>"
    );

    let py_verify = r#"
import xml.etree.ElementTree as ET, subprocess, shutil, tempfile, os, re

tree = ET.parse("contrib/mime/text-vnd.frameassembly.xml")
root = tree.getroot()
assert root.tag.endswith("mime-info"), f"Root element must be mime-info, got {root.tag}"

if shutil.which("update-mime-database") and shutil.which("gio"):
    with tempfile.TemporaryDirectory() as tmp:
        pkg_dir = os.path.join(tmp, "mime", "packages")
        os.makedirs(pkg_dir)
        shutil.copy("contrib/mime/text-vnd.frameassembly.xml", pkg_dir)
        env = os.environ.copy()
        env["XDG_DATA_HOME"] = tmp
        env["XDG_DATA_DIRS"] = f"{tmp}:/usr/local/share:/usr/share"
        subprocess.run(["update-mime-database", os.path.join(tmp, "mime")], env=env, check=True)

        r_fasm = subprocess.check_output(
            ["gio", "info", "-a", "standard::content-type,standard::fast-content-type",
             "contrib/linguist/samples/enterprise_snmpv3_and_tls.frasm"],
            env=env, text=True
        )
        assert "standard::content-type: text/vnd.frameassembly" in r_fasm, r_fasm
        assert "standard::fast-content-type: text/vnd.frameassembly" in r_fasm, r_fasm

        long_hdr = os.path.join(tmp, "long_comment_spec")
        with open(long_hdr, "w") as f:
            f.write("// " + ("A" * 320) + "\n// " + ("B" * 320) + "\nhost\tgw { ip 10.0.0.1 }\nflow f(a, b) { a -> b icmp }\ncompile { f(gw, gw) }\n")
        r_long = subprocess.check_output(["gio", "info", "-a", "standard::content-type", long_hdr], env=env, text=True)
        assert "standard::content-type: text/vnd.frameassembly" in r_long, r_long

        mac_only = os.path.join(tmp, "mac_only_spec")
        with open(mac_only, "w") as f:
            f.write("host sw1 { mac 00:1c:73:aa:bb:01 }\nhost sw2 { mac 00:1c:73:aa:bb:02 }\nflow f(a, b) { a -> b lldp }\ncompile { f(sw1, sw2) }\n")
        r_mac = subprocess.check_output(["gio", "info", "-a", "standard::content-type", mac_only], env=env, text=True)
        assert "standard::content-type: text/vnd.frameassembly" in r_mac, r_mac

        for name, body in [
            ("NOTES", "How to compile this project on localhost:\nRun make all.\n"),
            ("DocFile", "This host script runs on localhost port 8080.\n"),
        ]:
            p = os.path.join(tmp, name)
            with open(p, "w") as f:
                f.write(body)
            r_txt = subprocess.check_output(["gio", "info", "-a", "standard::content-type", p], env=env, text=True)
            assert "text/vnd.frameassembly" not in r_txt, f"False positive on {name}: {r_txt}"

lang_yml = open("contrib/linguist/languages.yml").read()
assert "wrap: false" not in lang_yml, "languages.yml must not include wrap: false"

heur_text = open("contrib/linguist/heuristics.yml").read()
patterns = [line.strip().strip("- ").strip("'") for line in heur_text.splitlines() if line.strip().startswith("- '")]
fasm_pats = [re.compile(p, re.MULTILINE) for p in patterns[:4]]
asm_pats = [re.compile(p, re.MULTILINE) for p in patterns[4:]]

def classify(text):
    if any(p.search(text) for p in fasm_pats):
        return "FrameAssembly"
    if any(p.search(text) for p in asm_pats):
        return "Assembly"
    return "Unknown"

assert classify("host gw { mac 00:11:22:33:44:55 ip 10.0.0.1 }") == "FrameAssembly"
assert classify("host sw { mac 00:11:22:33:44:55 }") == "FrameAssembly"
assert classify("c -> s dscp 46 ttl 64 srcport 50000 tcp syn sackperm") == "FrameAssembly"
assert classify("; host ip comment in x86 fasm\nformat ELF64 executable\nmacro compile {\n  mov eax, 1\n}\n") == "Assembly"
"#;

    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(py_verify)
        .status()
        .expect("Failed to invoke python3 MIME/Linguist verification");
    assert!(
        status.success(),
        "MIME XML / Linguist heuristics verification failed"
    );

    let mut matched_tokens = 0usize;
    for line in xml_text.lines() {
        if let Some(pos) = line.find("value=\"") {
            let after = &line[pos + 7..];
            if let Some(end) = after.find('"') {
                let raw_val = after[..end].replace("&#x09;", "\t");
                let token_str = raw_val.trim();
                let lexed = frameassembly::lexer::lex(token_str).unwrap_or_else(|e| {
                    panic!("MIME magic token {token_str:?} failed to lex: {e:?}")
                });
                assert_eq!(
                    lexed.len(),
                    1,
                    "MIME magic value {token_str:?} must lex to a single keyword token"
                );
                assert!(
                    !matches!(lexed[0].0, frameassembly::lexer::Token::Ident(_)),
                    "MIME magic value {token_str:?} must be a built-in v3.4.2 keyword, not Ident"
                );
                matched_tokens += 1;
            }
        }
    }
    assert!(
        matched_tokens >= 12,
        "Expected at least 12 magic match token clauses in MIME XML, got {matched_tokens}"
    );

    for entry in fs::read_dir("contrib/linguist/samples").expect("Missing contrib/linguist/samples")
    {
        let path = entry.expect("Invalid directory entry").path();
        if path.extension().is_some_and(|ext| ext == "frasm") {
            let src = fs::read_to_string(&path).expect("Failed to read Linguist sample");
            assert!(
                !src.to_ascii_lowercase().contains("loop "),
                "Linguist sample {} must not use removed loop syntax",
                path.display()
            );
            let prog = frameassembly::parser::parse_program(&src)
                .unwrap_or_else(|e| panic!("Failed to parse {}: {e:?}", path.display()));
            frameassembly::parser::validate_semantics(&prog, &src)
                .unwrap_or_else(|e| panic!("Failed semantics in {}: {e:?}", path.display()));
            let frames = frameassembly::backend::compile_program(&prog)
                .unwrap_or_else(|e| panic!("Failed compilation in {}: {e}", path.display()));
            assert!(
                frames.len() >= 4,
                "Linguist sample {} must emit at least 4 frames",
                path.display()
            );
        }
    }
}

/// Verifies `Cargo.toml` crates.io limits (`<= 5` keywords of `<= 20` ASCII chars, `<= 5`
/// categories, `120..=160` char `description`) and enforces one-word `FrameAssembly` branding and
/// accurate rootless terminology across documentation and configuration files.
#[test]
fn test_cargo_toml_seo_and_brand_terminology_invariants() {
    let cargo_toml = fs::read_to_string("Cargo.toml").expect("Missing Cargo.toml");
    let desc_line = cargo_toml
        .lines()
        .find(|l| l.starts_with("description = "))
        .expect("Missing description in Cargo.toml");
    let desc = desc_line
        .trim_start_matches("description = \"")
        .trim_end_matches('"');
    assert!(
        (120..=160).contains(&desc.len()) && desc.is_ascii(),
        "Cargo.toml description must be 120..=160 ASCII chars, got {} chars",
        desc.len()
    );

    let kw_line = cargo_toml
        .lines()
        .find(|l| l.starts_with("keywords = "))
        .expect("Missing keywords in Cargo.toml");
    let kws: Vec<&str> = kw_line
        .split('"')
        .skip(1)
        .step_by(2)
        .collect();
    assert!(
        (1..=5).contains(&kws.len()) && kws.iter().all(|k| k.len() <= 20 && k.is_ascii()),
        "Cargo.toml keywords must have <= 5 items of <= 20 ASCII chars each: {kws:?}"
    );

    let banned_two_word = concat!("frame", " ", "assembly");
    let banned_zero_dep = concat!("zero-", "dependency");
    let check_paths = [
        PathBuf::from("Cargo.toml"),
        PathBuf::from("README.md"),
        PathBuf::from("AGENTS.md"),
        PathBuf::from("CLAUDE.md"),
        PathBuf::from(".github/copilot-instructions.md"),
        PathBuf::from("llms.txt"),
        PathBuf::from("src/lib.rs"),
        PathBuf::from("contrib/iana/text-vnd.frameassembly.md"),
        PathBuf::from("contrib/mime/text-vnd.frameassembly.xml"),
        PathBuf::from("contrib/linguist/README.md"),
        PathBuf::from("contrib/linguist/languages.yml"),
        PathBuf::from("contrib/linguist/heuristics.yml"),
    ];

    for path in &check_paths {
        let lower = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()))
            .to_ascii_lowercase();
        assert!(
            !lower.contains(banned_two_word),
            "Found banned two-word brand in {}",
            path.display()
        );
        assert!(
            !lower.contains(banned_zero_dep),
            "Found banned dependency claim in {}",
            path.display()
        );
    }
}

/// Verifies that all four ecosystem publishing and metadata surfaces (`Cargo.toml`, `Cargo.lock`,
/// `src/lib.rs`, `frameassembly-wasm`, `frameassembly-vscode`, `install.sh`, `install.ps1`,
/// `CITATION.cff`, `codemeta.json`, `llms.txt`, and `llms-full.txt`) are synchronized at version
/// `3.4.2`, keep `cargo install frameassembly` featured, respect the `AGENTS.md <= 24,000`-byte cap,
/// and omit removed or internal-only distribution channels from user-facing `README.md`.
#[test]
fn test_ecosystem_v3_4_2_version_and_metadata_lockstep() {
    let cargo_toml = fs::read_to_string("Cargo.toml").expect("Missing Cargo.toml");
    assert!(
        cargo_toml.contains("version = \"3.4.2\"")
            && cargo_toml.contains("homepage = \"https://frameassembly-lang.dev/\""),
        "Cargo.toml must declare version = \"3.4.2\" and homepage = \"https://frameassembly-lang.dev/\""
    );

    let root_lock = fs::read_to_string("Cargo.lock")
        .expect("Missing Cargo.lock")
        .replace("\r\n", "\n");
    assert!(
        root_lock.contains("name = \"frameassembly\"\nversion = \"3.4.2\"\n"),
        "Cargo.lock must lock frameassembly to version 3.4.2"
    );

    let lib_rs = fs::read_to_string("src/lib.rs").expect("Missing src/lib.rs");
    assert!(
        lib_rs.contains("3.4.2") && lib_rs.contains("https://frameassembly-lang.dev/"),
        "src/lib.rs must reference version 3.4.2 and https://frameassembly-lang.dev/"
    );

    let wasm_cargo = fs::read_to_string("frameassembly-wasm/Cargo.toml")
        .expect("Missing frameassembly-wasm/Cargo.toml");
    assert!(
        wasm_cargo.contains("version = \"3.4.2\"")
            && wasm_cargo.contains("frameassembly = { path = \"..\", version = \"3.4.2\" }")
            && wasm_cargo.contains("homepage = \"https://frameassembly-lang.dev/\""),
        "frameassembly-wasm/Cargo.toml must declare version 3.4.2, pin frameassembly 3.4.2, and set homepage"
    );

    let wasm_lock = fs::read_to_string("frameassembly-wasm/Cargo.lock")
        .expect("Missing frameassembly-wasm/Cargo.lock")
        .replace("\r\n", "\n");
    assert!(
        wasm_lock.contains("name = \"frameassembly-wasm\"\nversion = \"3.4.2\"\n")
            && wasm_lock.contains("name = \"frameassembly\"\nversion = \"3.4.2\"\n"),
        "frameassembly-wasm/Cargo.lock must lock frameassembly-wasm and frameassembly to version 3.4.2"
    );

    let wasm_pkg = fs::read_to_string("frameassembly-wasm/package.json")
        .expect("Missing frameassembly-wasm/package.json");
    assert!(
        wasm_pkg.contains("\"version\": \"3.4.2\"")
            && wasm_pkg.contains("\"homepage\": \"https://frameassembly-lang.dev/\""),
        "frameassembly-wasm/package.json must declare version 3.4.2 and homepage"
    );

    let vscode_pkg = fs::read_to_string("frameassembly-vscode/package.json")
        .expect("Missing frameassembly-vscode/package.json");
    assert!(
        vscode_pkg.contains("\"version\": \"3.4.2\"")
            && vscode_pkg.contains("\"homepage\": \"https://frameassembly-lang.dev/\""),
        "frameassembly-vscode/package.json must declare version 3.4.2 and homepage"
    );

    let install_sh = fs::read_to_string("install.sh").expect("Missing install.sh");
    assert!(
        install_sh.contains("VSIX_VERSION=\"3.4.2\"")
            && install_sh.contains("RELEASE_VERSION=\"3.4.2\""),
        "install.sh must declare VSIX_VERSION=\"3.4.2\" and RELEASE_VERSION=\"3.4.2\""
    );

    let install_ps1 = fs::read_to_string("install.ps1").expect("Missing install.ps1");
    assert!(
        (install_ps1.contains("$ReleaseVersion = '3.4.2'")
            || install_ps1.contains("$ReleaseVersion = \"3.4.2\""))
            && (install_ps1.contains("$VsixVersion = '3.4.2'")
                || install_ps1.contains("$VsixVersion = \"3.4.2\"")),
        "install.ps1 must declare $ReleaseVersion = '3.4.2' and $VsixVersion = '3.4.2'"
    );

    let citation_cff = fs::read_to_string("CITATION.cff").expect("Missing CITATION.cff");
    assert!(
        (citation_cff.contains("version: 3.4.2") || citation_cff.contains("version: \"3.4.2\""))
            && citation_cff.contains("url: \"https://frameassembly-lang.dev/\""),
        "CITATION.cff must declare version 3.4.2 and url https://frameassembly-lang.dev/"
    );

    let codemeta_json = fs::read_to_string("codemeta.json").expect("Missing codemeta.json");
    assert!(
        codemeta_json.contains("\"version\": \"3.4.2\"")
            && codemeta_json.contains("\"url\": \"https://frameassembly-lang.dev/\""),
        "codemeta.json must declare version 3.4.2 and url https://frameassembly-lang.dev/"
    );

    let llms_txt = fs::read_to_string("llms.txt").expect("Missing llms.txt");
    assert!(
        llms_txt.contains("3.4.2")
            && llms_txt.contains("https://frameassembly-lang.dev/")
            && llms_txt.contains("cargo install frameassembly")
            && llms_txt.lines().count() < 512
            && llms_txt.len() < 25_000,
        "llms.txt must reference 3.4.2, cargo install, and https://frameassembly-lang.dev/ (< 512 lines, < 25 KB)"
    );

    let llms_full = fs::read_to_string("llms-full.txt").expect("Missing llms-full.txt");
    assert!(
        llms_full.contains("3.4.2")
            && llms_full.contains("https://frameassembly-lang.dev/")
            && llms_full.len() < 1_500_000
            && !llms_full.as_bytes().contains(&0),
        "llms-full.txt must reference 3.4.2, remain < 1,500,000 bytes, and contain zero NUL bytes"
    );

    let context7 = fs::read_to_string("context7.json").expect("Missing context7.json");
    assert!(
        context7.contains("\"version\": \"3.4.2\"")
            && context7.contains("https://frameassembly-lang.dev/"),
        "context7.json must declare version 3.4.2 and https://frameassembly-lang.dev/"
    );

    let agents_md = fs::read_to_string("AGENTS.md").expect("Missing AGENTS.md");
    assert!(
        agents_md.len() <= 24_000,
        "AGENTS.md must remain <= 24,000 bytes to stay under rule budget (got {} bytes)",
        agents_md.len()
    );
    for guide_path in ["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"] {
        let guide = fs::read_to_string(guide_path).expect("Missing AI guide");
        assert!(
            !guide.contains("](.agents/") && !guide.contains("](../.agents/"),
            "{} must not contain dead links to gitignored .agents/",
            guide_path
        );
    }

    let root_readme_lower = fs::read_to_string("README.md")
        .expect("Missing README.md")
        .to_ascii_lowercase();
    for excluded_channel in [
        "npm install frameassembly-wasm",
        "brew install",
        "scoop install",
        "scoop bucket",
    ] {
        assert!(
            !root_readme_lower.contains(excluded_channel),
            "Root README.md must not promote '{}'",
            excluded_channel
        );
    }

    for (
        doc_path,
        check_no_packet_studio,
        require_homepage,
        require_browser_link,
        check_removed_channels,
    ) in [
        ("README.md", true, true, true, true),
        ("frameassembly-vscode/README.md", true, false, false, true),
        ("frameassembly-wasm/README.md", true, true, false, false),
        ("contrib/linguist/README.md", true, true, false, false),
        ("contrib/packaging/README.md", true, true, false, true),
        ("AGENTS.md", false, true, false, false),
        ("CLAUDE.md", false, true, false, false),
        (".github/copilot-instructions.md", false, true, false, false),
    ] {
        let doc = fs::read_to_string(doc_path).unwrap_or_else(|_| panic!("Missing {}", doc_path));
        if check_no_packet_studio {
            assert!(
                !doc.contains("Packet Studio"),
                "{} must not contain stale 'Packet Studio' branding",
                doc_path
            );
        }
        if require_homepage {
            assert!(
                doc.contains("https://frameassembly-lang.dev/"),
                "{} must link https://frameassembly-lang.dev/",
                doc_path
            );
        }
        if require_browser_link {
            assert!(
                doc.contains("Try in Browser") || doc.contains("frameassembly-lang.dev"),
                "{} must highlight browser playground access",
                doc_path
            );
        }
        if check_removed_channels {
            let doc_lower = doc.to_ascii_lowercase();
            for removed in [
                concat!("win", "get install"),
                concat!("au", "r.archlinux.org"),
                concat!("yay -s ", "frameassembly"),
                concat!("open-", "vsx.org"),
            ] {
                assert!(
                    !doc_lower.contains(removed),
                    "{} must not reference removed channel '{}'",
                    doc_path,
                    removed
                );
            }
        }
    }

    for doc_path in ["README.md", "frameassembly-vscode/README.md", "contrib/packaging/README.md"] {
        let doc = fs::read_to_string(doc_path).expect("Read install doc");
        assert!(
            doc.contains("cargo install frameassembly"),
            "{} must prominently document `cargo install frameassembly`",
            doc_path
        );
    }
}

/// Verifies that the deprecated marketing slogan and hyphenated forms are absent across
/// documentation, manifests, metadata, source comments, and the packaged `.vsix`, and confirms
/// the root `README.md` heading and solo hobby-project maintenance notices.
#[test]
fn test_no_packets_as_code_slogan_anywhere() {
    let banned_slogans = [
        concat!("packets", " as code"),
        concat!("packets", "-as-code"),
        concat!("packet", " as code"),
        concat!("packet", "-as-code"),
    ];
    let check_paths = [
        "README.md",
        "Cargo.toml",
        "src/lib.rs",
        "src/main.rs",
        "assets/FrameAssembly_logo.svg",
        "llms.txt",
        "llms-full.txt",
        "context7.json",
        "codemeta.json",
        "CITATION.cff",
        "AGENTS.md",
        "CLAUDE.md",
        ".github/copilot-instructions.md",
        ".github/SECURITY.md",
        ".github/ISSUE_TEMPLATE/config.yml",
        "frameassembly-vscode/README.md",
        "frameassembly-vscode/package.json",
        "frameassembly-vscode/wasm/package.json",
        "frameassembly-wasm/README.md",
        "frameassembly-wasm/package.json",
        "contrib/iana/text-vnd.frameassembly.md",
        "contrib/linguist/README.md",
        "contrib/dataset/croissant.json",
        "contrib/packaging/README.md",
        "contrib/mime/README.md",
    ];

    for path in check_paths {
        let lower = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read {path}: {e}"))
            .to_ascii_lowercase();
        for slogan in banned_slogans {
            assert!(
                !lower.contains(slogan),
                "Found banned slogan '{slogan}' in {path}"
            );
        }
    }

    let py_vsix_check = r#"
import zipfile

banned = [
    "packets" + " as code",
    "packets" + "-as-code",
    "packet" + " as code",
    "packet" + "-as-code",
]
entries = [
    "extension.vsixmanifest",
    "extension/readme.md",
    "extension/package.json",
    "extension/wasm/package.json",
]
with zipfile.ZipFile("frameassembly-vscode/frameassembly-vscode-3.4.2.vsix", "r") as zf:
    for entry in entries:
        text = zf.read(entry).decode("utf-8").lower()
        for slogan in banned:
            assert slogan not in text, f"Found banned slogan {slogan!r} in VSIX entry {entry}"
"#;
    let status = std::process::Command::new("python3")
        .arg("-c")
        .arg(py_vsix_check)
        .status()
        .expect("Failed to invoke python3 for VSIX slogan verification");
    assert!(status.success(), "Packaged VSIX slogan verification failed");

    let readme = fs::read_to_string("README.md")
        .expect("Failed to read README.md")
        .replace("\r\n", "\n");
    assert!(
        readme.starts_with("# FrameAssembly"),
        "README.md must start with '# FrameAssembly'"
    );
    assert!(
        readme.contains("hobby project") && readme.contains("best-effort"),
        "README.md must mention 'hobby project' and 'best-effort'"
    );

    let security = fs::read_to_string(".github/SECURITY.md")
        .expect("Failed to read .github/SECURITY.md");
    assert!(
        security.contains("hobby project") && security.contains("best-effort"),
        ".github/SECURITY.md must mention 'hobby project' and 'best-effort'"
    );
}

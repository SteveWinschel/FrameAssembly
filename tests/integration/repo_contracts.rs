//! High-signal repository regression contracts: fail-closed documented `.frasm` block compilation,
//! `llms*.txt` protocol/modifier parity against `frameassembly::ast::registry`, lexer/parser/TextMate
//! keyword sync, 4-manifest version lockstep, and VS Code/MIME/NUL/`.gitignore` sanity.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use frameassembly::ast::registry::{
    ALL_PROTOCOLS, ProtocolMeta, SNMP_VALUE_KEYWORDS, STRUCTURAL_KEYWORDS, TIME_UNITS,
    UNIVERSAL_MODIFIERS,
};
use frameassembly::backend::compile_program;
use frameassembly::lexer::{Token, lex};
use frameassembly::parser::{parse_program, validate_semantics};

/// Recursively collects all files matching `extension` under `dir`.
fn collect_files_with_ext(dir: &Path, extension: &str, results: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files_with_ext(&path, extension, results);
            } else if path.extension().and_then(|s| s.to_str()) == Some(extension) {
                results.push(path);
            }
        }
    }
}

/// Extracts and fail-closed compiles every fenced ````frameassembly` and ````frasm` block in `path`.
fn verify_frasm_blocks_in_file(path: &Path) -> Result<usize, String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    let is_rs = path.extension().and_then(|s| s.to_str()) == Some("rs");
    let mut in_block = false;
    let mut current_block = String::new();
    let mut block_start_line = 0usize;
    let mut compiled = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let stripped = if is_rs {
            let lead = line.trim_start();
            lead.strip_prefix("//! ")
                .or_else(|| lead.strip_prefix("//!"))
                .or_else(|| lead.strip_prefix("/// "))
                .or_else(|| lead.strip_prefix("///"))
                .unwrap_or(line)
        } else {
            line
        };
        let trimmed = stripped.trim();

        if !in_block
            && (trimmed.starts_with("```frameassembly") || trimmed.starts_with("```frasm"))
        {
            in_block = true;
            current_block.clear();
            block_start_line = idx + 1;
        } else if in_block && trimmed.starts_with("```") {
            in_block = false;
            let snippet = current_block.trim();
            if snippet.is_empty() {
                return Err(format!(
                    "{}:{block_start_line}: Empty fenced .frasm block",
                    path.display()
                ));
            }
            let prog = parse_program(snippet).map_err(|e| {
                format!(
                    "{}:{block_start_line}: Fenced .frasm block failed to parse: {e:?}",
                    path.display()
                )
            })?;
            validate_semantics(&prog, snippet).map_err(|e| {
                format!(
                    "{}:{block_start_line}: Fenced .frasm block failed semantic validation: {e:?}",
                    path.display()
                )
            })?;
            compile_program(&prog).map_err(|e| {
                format!(
                    "{}:{block_start_line}: Fenced .frasm block failed wire compilation: {e}",
                    path.display()
                )
            })?;
            compiled += 1;
        } else if in_block {
            current_block.push_str(stripped);
            current_block.push('\n');
        }
    }

    if in_block {
        return Err(format!(
            "{}:{block_start_line}: Unclosed fenced .frasm block",
            path.display()
        ));
    }
    Ok(compiled)
}

/// Replaces `"..."` and `<...>` argument placeholders in a Section 2 bracket group with `<ARG>`.
fn normalize_bracket_placeholders(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            for next in chars.by_ref() {
                if next == '"' {
                    break;
                }
            }
            out.push_str("<ARG>");
        } else if ch == '<' {
            for next in chars.by_ref() {
                if next == '>' {
                    break;
                }
            }
            out.push_str("<ARG>");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Compiles every standalone fenced ````frameassembly`/`frasm` block across tracked docs and `src/`.
#[test]
fn test_documented_frasm_blocks_compile() {
    let mut targets: Vec<PathBuf> = [
        "README.md",
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
        ".github/SECURITY.md",
        "llms.txt",
        "llms-full.txt",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    collect_files_with_ext(Path::new("src"), "rs", &mut targets);

    let mut total_compiled = 0usize;
    let mut errors = Vec::new();
    for path in &targets {
        match verify_frasm_blocks_in_file(path) {
            Ok(n) => total_compiled += n,
            Err(e) => errors.push(e),
        }
    }
    assert!(
        errors.is_empty(),
        "Documented .frasm code block compilation failures:\n{}",
        errors.join("\n")
    );
    assert!(total_compiled >= 5, "Expected >= 5 compiled doc blocks, got {total_compiled}");
}

/// Verifies `llms.txt` lists all 206 protocols and `llms-full.txt` Section 2 matches `registry.rs`.
#[test]
fn test_llms_protocol_and_modifier_registry_parity() {
    assert_eq!(ALL_PROTOCOLS.len(), 206, "Expected 206 registered protocols");
    let meta_by_kw: HashMap<&str, &ProtocolMeta> =
        ALL_PROTOCOLS.iter().map(|m| (m.keyword, m)).collect();

    let llms_txt = fs::read_to_string("llms.txt").expect("Missing llms.txt");
    let llms_words: HashSet<&str> = llms_txt
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .collect();
    for meta in ALL_PROTOCOLS {
        assert!(
            llms_words.contains(meta.keyword),
            "llms.txt missing protocol keyword '{}'",
            meta.keyword
        );
    }

    let llms_full = fs::read_to_string("llms-full.txt").expect("Missing llms-full.txt");
    let sec2 = llms_full
        .split_once("\n## 2.")
        .and_then(|(_, rest)| rest.split_once("\n## 3."))
        .map(|(s2, _)| s2)
        .expect("llms-full.txt must contain '## 2.' and '## 3.' sections");

    let valid_transports = ["tcp", "udp", "sctp", "dccp", "udplite"];
    let mut seen_protos = HashSet::new();
    let mut violations = Vec::new();

    for line in sec2.lines() {
        let trimmed = line.trim();
        let Some((_, after_num)) = trimmed.split_once(". **`") else {
            continue;
        };
        if !trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let Some((proto, after_bold)) = after_num.split_once("`**") else {
            continue;
        };
        let Some(&meta) = meta_by_kw.get(proto) else {
            violations.push(format!("Unknown Section 2 protocol heading '{proto}'"));
            continue;
        };
        if !seen_protos.insert(proto) {
            violations.push(format!("Duplicate Section 2 protocol heading '{proto}'"));
        }

        let marker = format!(": `{proto}");
        let Some((_, after_proto)) = after_bold.split_once(&marker) else {
            violations.push(format!("Missing syntax template `{proto} ...` for '{proto}'"));
            continue;
        };
        let Some((template_tail, _)) = after_proto.split_once('`') else {
            violations.push(format!("Unclosed syntax backtick for '{proto}'"));
            continue;
        };

        let mut scan = template_tail;
        while let Some((_, after_open)) = scan.split_once('[') {
            let Some((raw_group, rest)) = after_open.split_once(']') else {
                violations.push(format!("Unclosed '[' in '{proto}' syntax template"));
                break;
            };
            scan = rest;
            let norm = normalize_bracket_placeholders(raw_group);
            let group = norm.trim();
            if let Some(carriers) = group.strip_prefix("transport ") {
                assert!(UNIVERSAL_MODIFIERS.contains(&"transport"));
                for tr in carriers.split('|').map(str::trim) {
                    if !valid_transports.contains(&tr) {
                        violations.push(format!("Invalid transport '{tr}' documented on '{proto}'"));
                    }
                }
                continue;
            }
            if proto == "snmp3"
                && (group.starts_with("auth ") || group.starts_with("priv "))
                && let Some((head, tail)) = group.split_once(' ')
            {
                if !meta.has_modifier(head) {
                    violations.push(format!("'{proto}' missing modifier '{head}' in registry"));
                }
                for alg in tail
                    .replace("<ARG>", " ")
                    .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
                    .filter(|w| !w.is_empty())
                {
                    if !SNMP_VALUE_KEYWORDS.contains(&alg) {
                        violations.push(format!("Unknown SNMPv3 algorithm '{alg}' in llms-full.txt"));
                    }
                }
                continue;
            }
            for alt in group.split('|') {
                let Some(first) = alt.split_whitespace().next() else {
                    continue;
                };
                let kw = first.trim_end_matches('.');
                if kw.is_empty() || kw == "<ARG>" {
                    continue;
                }
                let known = meta.has_modifier(kw)
                    || UNIVERSAL_MODIFIERS.contains(&kw)
                    || (matches!(proto, "snmp1" | "snmp2" | "snmp3")
                        && SNMP_VALUE_KEYWORDS.contains(&kw));
                if !known {
                    violations.push(format!(
                        "llms-full.txt Section 2 documents phantom modifier '{kw}' on '{proto}'"
                    ));
                }
            }
        }
    }

    for meta in ALL_PROTOCOLS {
        if !seen_protos.contains(meta.keyword) {
            violations.push(format!(
                "llms-full.txt Section 2 missing protocol '{}'",
                meta.keyword
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "llms-full.txt Section 2 / registry.rs parity violations:\n{}",
        violations.join("\n")
    );
}

/// Verifies `[a-z0-9]+` lexer tokens, `src/parser/` `Token::*` wiring, and TextMate keyword sync.
#[test]
fn test_lexer_parser_and_textmate_keyword_sync() {
    let lexer_src = fs::read_to_string("src/lexer/mod.rs").expect("Missing src/lexer/mod.rs");
    assert!(
        !lexer_src.contains("ignore(ascii_case)"),
        "src/lexer/mod.rs must not use ignore(ascii_case)"
    );
    let punct: HashSet<&str> = ["{", "}", "(", ")", "->", "<-", ","].into_iter().collect();
    let mut keywords = HashSet::new();
    let mut variants = HashSet::new();
    let mut in_enum = false;

    for line in lexer_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#[token(\"")
            && let Some(end_idx) = rest.find('"')
        {
            let tok = &rest[..end_idx];
            if !punct.contains(tok) {
                assert!(
                    !tok.is_empty()
                        && tok.chars().next().unwrap().is_ascii_lowercase()
                        && tok.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && tok != "loop",
                    "Invalid lexer keyword '{tok}' in src/lexer/mod.rs"
                );
                keywords.insert(tok.to_string());
            }
        }
        if trimmed.starts_with("pub enum Token") {
            in_enum = true;
            continue;
        }
        if in_enum && trimmed == "}" {
            in_enum = false;
        } else if in_enum && !trimmed.starts_with("//") {
            let rhs = trimmed.rsplit_once(']').map_or(trimmed, |(_, r)| r.trim());
            let name = rhs.split('(').next().unwrap_or("").trim_end_matches(',').trim();
            if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                variants.insert(name.to_string());
            }
        }
    }

    let mut parser_files = Vec::new();
    collect_files_with_ext(Path::new("src/parser"), "rs", &mut parser_files);
    let all_parser_src: String = parser_files
        .iter()
        .map(|p| fs::read_to_string(p).expect("read parser file"))
        .collect::<Vec<_>>()
        .join("\n");
    for variant in &variants {
        let pat = format!("Token::{variant}");
        assert!(all_parser_src.contains(&pat), "src/parser/ missing wiring for {pat}");
    }

    let tm_json = fs::read_to_string("frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json")
        .expect("Missing frameassembly.tmLanguage.json");
    for kw in &keywords {
        assert!(tm_json.contains(kw.as_str()), "frameassembly.tmLanguage.json missing '{kw}'");
    }
    for reg_kw in STRUCTURAL_KEYWORDS
        .iter()
        .chain(TIME_UNITS.iter())
        .chain(UNIVERSAL_MODIFIERS.iter())
        .chain(SNMP_VALUE_KEYWORDS.iter())
        .copied()
        .chain(ALL_PROTOCOLS.iter().flat_map(|m| {
            core::iter::once(m.keyword).chain(m.modifiers.iter().copied())
        }))
    {
        assert!(keywords.contains(reg_kw), "registry.rs keyword '{reg_kw}' missing from lexer");
    }
}

/// Verifies 4-manifest `X.Y.Z` version lockstep, `Cargo.lock`, and Crates.io keyword lengths.
#[test]
fn test_four_manifest_version_lockstep_and_cargo_keywords() {
    let ver = env!("CARGO_PKG_VERSION");
    let cargo_toml = fs::read_to_string("Cargo.toml").expect("Missing Cargo.toml");
    assert!(cargo_toml.contains(&format!("version = \"{ver}\"")));
    let kw_line = cargo_toml
        .lines()
        .find(|l| l.starts_with("keywords = "))
        .expect("Missing keywords in Cargo.toml");
    let kws: Vec<&str> = kw_line.split('"').skip(1).step_by(2).collect();
    assert!(
        (1..=5).contains(&kws.len()) && kws.iter().all(|k| k.len() <= 20 && k.is_ascii()),
        "Cargo.toml keywords must have 1..=5 ASCII items of <= 20 chars: {kws:?}"
    );

    let root_lock = fs::read_to_string("Cargo.lock").expect("Missing Cargo.lock").replace("\r\n", "\n");
    assert!(root_lock.contains(&format!("name = \"frameassembly\"\nversion = \"{ver}\"\n")));

    let wasm_cargo = fs::read_to_string("frameassembly-wasm/Cargo.toml").expect("Missing wasm Cargo.toml");
    assert!(
        wasm_cargo.contains(&format!("version = \"{ver}\""))
            && wasm_cargo.contains(&format!("path = \"..\", version = \"{ver}\"")),
        "frameassembly-wasm/Cargo.toml must lock version {ver}"
    );
    for pkg in ["frameassembly-wasm/package.json", "frameassembly-vscode/package.json"] {
        let json = fs::read_to_string(pkg).unwrap_or_else(|e| panic!("Missing {pkg}: {e}"));
        assert!(json.contains(&format!("\"version\": \"{ver}\"")), "{pkg} version mismatch");
    }
}

/// Verifies VS Code PNG/JSON/snippets, MIME XML `lex()`, NUL/link hygiene, `.gitignore`, and `bash -n`.
#[test]
fn test_vscode_mime_nul_and_gitignore_sanity() {
    let icon = fs::read("frameassembly-vscode/icon.png").expect("Missing VS Code icon.png");
    assert_eq!(&icon[..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    let w = u32::from_be_bytes([icon[16], icon[17], icon[18], icon[19]]);
    let h = u32::from_be_bytes([icon[20], icon[21], icon[22], icon[23]]);
    assert_eq!((w, h), (256, 256), "icon.png must be 256x256");

    let json_files = [
        "frameassembly-wasm/package.json",
        "frameassembly-vscode/package.json",
        "frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json",
        "frameassembly-vscode/snippets/frameassembly.json",
    ];
    for jf in json_files {
        assert!(Path::new(jf).exists(), "Missing required JSON file {jf}");
    }
    let vscode_pkg = fs::read_to_string("frameassembly-vscode/package.json").unwrap();
    assert!(
        vscode_pkg.contains("\"snippets\"") && vscode_pkg.contains("snippets/frameassembly.json"),
        "frameassembly-vscode/package.json must contribute snippets/frameassembly.json"
    );
    let py_status = Command::new("python3")
        .arg("-c")
        .arg("import json, sys, xml.etree.ElementTree as ET; [json.load(open(p, encoding='utf-8')) for p in sys.argv[1:-1]]; ET.parse(sys.argv[-1])")
        .args(json_files)
        .arg("contrib/mime/text-vnd.frameassembly.xml")
        .status()
        .expect("invoke python3 JSON/XML validator");
    assert!(py_status.success(), "JSON or MIME XML schema parse failed");

    let xml_text = fs::read_to_string("contrib/mime/text-vnd.frameassembly.xml").unwrap();
    let mut magic_tokens = 0usize;
    for line in xml_text.lines() {
        if let Some((_, after)) = line.split_once("value=\"")
            && let Some((val, _)) = after.split_once('"')
        {
            let tok = val.replace("&#x09;", "\t");
            let lexed = lex(tok.trim()).expect("MIME magic token must lex");
            assert!(lexed.len() == 1 && !matches!(lexed[0].0, Token::Ident(_)));
            magic_tokens += 1;
        }
    }
    assert!(magic_tokens >= 12, "Expected >= 12 MIME magic tokens, got {magic_tokens}");

    let mut rs_files = Vec::new();
    for dir in ["src", "frameassembly-wasm/src", "tests"] {
        collect_files_with_ext(Path::new(dir), "rs", &mut rs_files);
    }
    for path in &rs_files {
        assert!(!fs::read(path).unwrap().contains(&0), "NUL byte in {}", path.display());
    }
    for doc in [
        "README.md",
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
        ".github/SECURITY.md",
        "llms.txt",
        "llms-full.txt",
    ] {
        let bytes = fs::read(doc).unwrap_or_else(|e| panic!("Missing {doc}: {e}"));
        assert!(!bytes.contains(&0), "NUL byte in {doc}");
        let text = String::from_utf8(bytes).expect("UTF-8 doc");
        assert!(
            !text.contains("](.agents/") && !text.contains("](../.agents/"),
            "{doc} must not link gitignored .agents/"
        );
    }

    let gitignore = fs::read_to_string(".gitignore").expect("Missing .gitignore");
    for pat in [".agents/", "frameassembly-vscode/wasm/", "wasm-dist/", "*.vsix", "temp/", "*.pcap", "*.pcapng"] {
        assert!(gitignore.lines().any(|l| l.trim() == pat), ".gitignore missing '{pat}'");
    }

    if cfg!(unix) {
        for script in [
            "install.sh",
            "contrib/packaging/apt/build-deb.sh",
            "contrib/packaging/update-checksums.sh",
        ] {
            let out = Command::new("bash").arg("-n").arg(script).output().expect("run bash -n");
            assert!(out.status.success(), "bash -n failed on {script}");
        }
    }
}

//! High-signal repository regression contracts: fail-closed documented `.frasm` block compilation,
//! `llms*.txt` and `docs/protocols/*.md` parity against `frameassembly::ast::registry`, Docs7 /
//! Context7 / `CITATION.cff` / `datasets/` validation, lexer/parser/TextMate keyword sync,
//! 4-manifest version lockstep, and VS Code/MIME/NUL/`.gitignore` sanity.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use frameassembly::ast::Protocol;
use frameassembly::ast::registry::{
    ALL_PROTOCOLS, ProtocolMeta, SNMP_VALUE_KEYWORDS, STRUCTURAL_KEYWORDS, TIME_UNITS,
    TransportClass, UNIVERSAL_MODIFIERS, protocol_meta,
};
use frameassembly::backend::compile_program;
use frameassembly::lexer::{Token, lex};
use frameassembly::linker::load_virtual_project;
use frameassembly::parser::{CompileLimits, validate_semantics};

/// Returns `true` when tests execute inside the full git checkout rather than an unpacked crate.
fn is_in_git_repo() -> bool {
    Path::new(".git").exists()
}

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

        if !in_block && (trimmed.starts_with("```frameassembly") || trimmed.starts_with("```frasm"))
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
            let virtual_files = BTreeMap::new();
            let project = load_virtual_project(
                "doc.frasm",
                snippet,
                &virtual_files,
                false,
                CompileLimits::WASM,
            )
            .map_err(|e| {
                format!(
                    "{}:{block_start_line}: Fenced .frasm block failed to load: {e:?}",
                    path.display()
                )
            })?;
            project
                .with_program(|prog| {
                    validate_semantics(prog, snippet).map_err(|e| {
                        format!(
                            "{}:{block_start_line}: Fenced .frasm block failed semantic validation: {e:?}",
                            path.display()
                        )
                    })?;
                    compile_program(prog).map_err(|e| {
                        format!(
                            "{}:{block_start_line}: Fenced .frasm block failed wire compilation: {e}",
                            path.display()
                        )
                    })
                })
                .map_err(|e| {
                    format!(
                        "{}:{block_start_line}: Fenced .frasm block failed to parse: {e:?}",
                        path.display()
                    )
                })??;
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

/// Compiles every standalone fenced ````frameassembly`/`frasm` block across tracked docs, `docs/`,
/// `skills/`, `datasets/`, `contrib/datasets/`, and `src/`.
#[test]
fn test_documented_frasm_blocks_compile() {
    let in_git_repo = is_in_git_repo();
    let mut targets: Vec<PathBuf> = vec![PathBuf::from("README.md")];
    for excluded_doc in [
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
        "contrib/datasets/README.md",
        "datasets/README.md",
        ".github/SECURITY.md",
        "llms.txt",
        "llms-small.txt",
        "llms-full.txt",
    ] {
        let excluded_path = PathBuf::from(excluded_doc);
        if in_git_repo || excluded_path.is_file() {
            targets.push(excluded_path);
        }
    }
    collect_files_with_ext(Path::new("docs"), "md", &mut targets);
    collect_files_with_ext(Path::new("src"), "rs", &mut targets);

    let mut total_compiled = 0usize;
    let mut errors = Vec::new();
    for path in &targets {
        match verify_frasm_blocks_in_file(path) {
            Ok(count) => total_compiled += count,
            Err(error) => errors.push(error),
        }
    }
    assert!(
        errors.is_empty(),
        "Documented .frasm code block compilation failures:\n{}",
        errors.join("\n")
    );
    assert!(
        total_compiled >= 5,
        "Expected >= 5 compiled doc blocks, got {total_compiled}"
    );
}

/// Parses numbered protocol signature lines (`. **\`<proto>\`** ...: \`<proto> [...]``) in
/// `markdown`, verifies non-empty `- Defaults:` lines, and records duplicate, unknown, or
/// phantom-modifier violations against `meta_by_keyword`.
fn check_protocol_registry_parity(
    markdown: &str,
    source_label: &str,
    meta_by_keyword: &HashMap<&'static str, &'static ProtocolMeta>,
    seen_protocols: &mut HashSet<&'static str>,
    violations: &mut Vec<String>,
) -> usize {
    let valid_transports = ["tcp", "udp", "sctp", "dccp", "udplite"];
    let mut pending_defaults_for: Option<&'static str> = None;
    let mut defaults_count = 0usize;

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(defaults_rest) = trimmed.strip_prefix("- Defaults:") {
            if let Some(proto_kw) = pending_defaults_for.take() {
                if defaults_rest.trim().is_empty() {
                    violations.push(format!(
                        "{source_label}: '{proto_kw}' has empty '- Defaults:' line"
                    ));
                } else {
                    defaults_count += 1;
                }
            } else {
                violations.push(format!(
                    "{source_label}: Orphaned or duplicate '- Defaults:' line: {trimmed}"
                ));
            }
            continue;
        }
        if trimmed.starts_with("## ") || trimmed.starts_with("### ") {
            if let Some(prev_proto) = pending_defaults_for.take() {
                violations.push(format!(
                    "{source_label}: '{prev_proto}' missing non-empty '- Defaults:' line"
                ));
            }
            continue;
        }
        let Some((_, after_num)) = trimmed.split_once(". **`") else {
            continue;
        };
        if !trimmed.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
            continue;
        }
        if let Some(prev_proto) = pending_defaults_for.take() {
            violations.push(format!(
                "{source_label}: '{prev_proto}' missing non-empty '- Defaults:' line"
            ));
        }
        let Some((protocol_name, after_bold)) = after_num.split_once("`**") else {
            continue;
        };
        let Some(&meta) = meta_by_keyword.get(protocol_name) else {
            violations.push(format!(
                "{source_label}: Unknown protocol heading '{protocol_name}'"
            ));
            continue;
        };
        pending_defaults_for = Some(meta.keyword);
        if !seen_protocols.insert(meta.keyword) {
            violations.push(format!(
                "{source_label}: Duplicate protocol heading '{protocol_name}'"
            ));
        }

        let marker = format!(": `{protocol_name}");
        let Some((_, after_protocol)) = after_bold.split_once(&marker) else {
            violations.push(format!(
                "{source_label}: Missing syntax template `{protocol_name} ...` for '{protocol_name}'"
            ));
            continue;
        };
        let Some((template_tail, _)) = after_protocol.split_once('`') else {
            violations.push(format!(
                "{source_label}: Unclosed syntax backtick for '{protocol_name}'"
            ));
            continue;
        };
        if template_tail.contains("<arg>") {
            violations.push(format!(
                "{source_label}: '{protocol_name}' contains banned untyped '<arg>' placeholder in syntax template"
            ));
        }

        let normalized_tail = normalize_bracket_placeholders(template_tail).replace("<ARG>", " ");
        let documented_modifiers: HashSet<&str> = normalized_tail
            .split(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit()))
            .filter(|word| !word.is_empty())
            .collect();
        for &modifier_keyword in meta.modifiers {
            if !documented_modifiers.contains(modifier_keyword) {
                violations.push(format!(
                    "{source_label}: '{protocol_name}' missing registry modifier '{modifier_keyword}'"
                ));
            }
        }

        let mut scan = template_tail;
        while let Some((_, after_open)) = scan.split_once('[') {
            let Some((raw_group, rest)) = after_open.split_once(']') else {
                violations.push(format!(
                    "{source_label}: Unclosed '[' in '{protocol_name}' syntax template"
                ));
                break;
            };
            scan = rest;
            let normalized = normalize_bracket_placeholders(raw_group);
            let group = normalized.trim();
            if let Some(carriers) = group.strip_prefix("transport ") {
                assert!(UNIVERSAL_MODIFIERS.contains(&"transport"));
                for carrier in carriers.split('|').map(str::trim) {
                    if !valid_transports.contains(&carrier) {
                        violations.push(format!(
                            "{source_label}: Invalid transport '{carrier}' documented on '{protocol_name}'"
                        ));
                        continue;
                    }
                    let tp = match carrier {
                        "tcp" => frameassembly::ast::TransportProto::Tcp,
                        "udp" => frameassembly::ast::TransportProto::Udp,
                        "sctp" => frameassembly::ast::TransportProto::Sctp,
                        "dccp" => frameassembly::ast::TransportProto::Dccp,
                        "udplite" => frameassembly::ast::TransportProto::Udplite,
                        _ => unreachable!(),
                    };
                    if !meta.supports_transport(tp) {
                        violations.push(format!(
                            "{source_label}: Protocol '{protocol_name}' ({:?}) documents unsupported transport '{carrier}'",
                            meta.transport
                        ));
                    }
                }
                continue;
            }
            if protocol_name == "snmp3"
                && (group.starts_with("auth ") || group.starts_with("priv "))
                && let Some((head, tail)) = group.split_once(' ')
            {
                if !meta.has_modifier(head) {
                    violations.push(format!(
                        "{source_label}: '{protocol_name}' missing modifier '{head}' in registry"
                    ));
                }
                for algorithm in tail
                    .replace("<ARG>", " ")
                    .split(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit()))
                    .filter(|word| !word.is_empty())
                {
                    if !SNMP_VALUE_KEYWORDS.contains(&algorithm) {
                        violations.push(format!(
                            "{source_label}: Unknown SNMPv3 algorithm '{algorithm}'"
                        ));
                    }
                }
                continue;
            }
            for alternative in group.split('|') {
                let Some(first) = alternative.split_whitespace().next() else {
                    continue;
                };
                let keyword = first.trim_end_matches('.');
                if keyword.is_empty() || keyword == "<ARG>" {
                    continue;
                }
                let known = meta.has_modifier(keyword)
                    || UNIVERSAL_MODIFIERS.contains(&keyword)
                    || (matches!(protocol_name, "snmp1" | "snmp2" | "snmp3")
                        && SNMP_VALUE_KEYWORDS.contains(&keyword));
                if !known {
                    violations.push(format!(
                        "{source_label}: phantom modifier '{keyword}' on '{protocol_name}'"
                    ));
                }
            }
        }
    }

    if let Some(prev_proto) = pending_defaults_for.take() {
        violations.push(format!(
            "{source_label}: '{prev_proto}' missing non-empty '- Defaults:' line"
        ));
    }
    defaults_count
}

/// Checks whether a Markdown file starts with valid YAML frontmatter containing non-empty `title`
/// and `description` entries before the closing `---` delimiter.
fn verify_yaml_frontmatter(path: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
    let normalized = raw.replace("\r\n", "\n");
    let Some(after_open) = normalized.strip_prefix("---\n") else {
        return Err(format!(
            "{}: missing opening YAML frontmatter '---'",
            path.display()
        ));
    };
    let Some((frontmatter, _)) = after_open.split_once("\n---") else {
        return Err(format!(
            "{}: missing closing YAML frontmatter '---'",
            path.display()
        ));
    };
    for required_key in ["title:", "description:"] {
        let value = frontmatter
            .lines()
            .find_map(|line| line.trim().strip_prefix(required_key))
            .map(|val| val.trim().trim_matches('"').trim_matches('\'').trim());
        if value.is_none_or(str::is_empty) {
            return Err(format!(
                "{}: YAML frontmatter missing non-empty '{required_key}'",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Verifies `Protocol::Mdns` uses UDP `5353` and all 1,175 `ALL_PROTOCOLS` entries agree on
/// `TransportClass` versus `default_tcp`.
#[test]
fn test_registry_transport_class_consistency() {
    let mdns_meta = protocol_meta(Protocol::Mdns);
    assert_eq!(mdns_meta.transport, TransportClass::L7Udp);
    assert!(!mdns_meta.default_tcp);
    assert_eq!(mdns_meta.default_port, Some(5353));

    for meta in ALL_PROTOCOLS {
        match meta.transport {
            TransportClass::L3Tcp | TransportClass::L7Tcp => {
                assert!(
                    meta.default_tcp,
                    "Protocol '{}' ({:?}) must have default_tcp = true",
                    meta.keyword, meta.transport
                );
            }
            TransportClass::L2MacOnly
            | TransportClass::L2OptionalUdp
            | TransportClass::L3Raw
            | TransportClass::L3Udp
            | TransportClass::L3UdpOptional
            | TransportClass::L7Udp
            | TransportClass::L7Sctp => {
                assert!(
                    !meta.default_tcp,
                    "Protocol '{}' ({:?}) must have default_tcp = false",
                    meta.keyword, meta.transport
                );
            }
            TransportClass::L4Native => {
                assert_eq!(
                    meta.default_tcp,
                    meta.protocol == Protocol::Tcp,
                    "L4 protocol '{}' default_tcp mismatch",
                    meta.keyword
                );
            }
            TransportClass::L3DualTcpUdp | TransportClass::L7DualTcpUdp => {}
        }
    }
}

/// Verifies `llms.txt` lists all 1,175 protocols, keeps `## Optional` strictly 1-link-per-bullet,
/// and `llms-full.txt` Section 2 matches `registry.rs`.
#[test]
fn test_llms_protocol_and_modifier_registry_parity() {
    assert_eq!(
        ALL_PROTOCOLS.len(),
        1175,
        "Expected 1175 registered protocols"
    );
    if !is_in_git_repo()
        && (!Path::new("llms.txt").is_file() || !Path::new("llms-full.txt").is_file())
    {
        return;
    }
    let meta_by_keyword: HashMap<&'static str, &'static ProtocolMeta> = ALL_PROTOCOLS
        .iter()
        .map(|meta| (meta.keyword, meta))
        .collect();

    let llms_txt = fs::read_to_string("llms.txt").expect("Missing llms.txt");
    let llms_words: HashSet<&str> = llms_txt
        .split(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit()))
        .filter(|word| !word.is_empty())
        .collect();
    for meta in ALL_PROTOCOLS {
        assert!(
            llms_words.contains(meta.keyword),
            "llms.txt missing protocol keyword '{}'",
            meta.keyword
        );
    }

    if let Some((_, opt_section)) = llms_txt.split_once("\n## Optional") {
        let opt_body = opt_section
            .split_once("\n## ")
            .map_or(opt_section, |(b, _)| b);
        for line in opt_body.lines() {
            let t = line.trim();
            if t.starts_with("- ") {
                assert!(
                    t.starts_with("- [") && t.contains("](") && t.matches("](").count() == 1,
                    "llms.txt ## Optional bullet must contain exactly 1 Markdown link: {t}"
                );
            }
        }
    }

    let llms_full = fs::read_to_string("llms-full.txt").expect("Missing llms-full.txt");
    let section_2 = llms_full
        .split_once("\n## 2.")
        .and_then(|(_, rest)| rest.split_once("\n## 3."))
        .map(|(body, _)| body)
        .expect("llms-full.txt must contain '## 2.' and '## 3.' sections");

    let mut seen_protocols = HashSet::new();
    let mut violations = Vec::new();
    let defaults_count = check_protocol_registry_parity(
        section_2,
        "llms-full.txt Section 2",
        &meta_by_keyword,
        &mut seen_protocols,
        &mut violations,
    );

    for meta in ALL_PROTOCOLS {
        if !seen_protocols.contains(meta.keyword) {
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
    assert_eq!(
        defaults_count, 1175,
        "llms-full.txt Section 2 must contain 1,175 non-empty '- Defaults:' lines"
    );
}

/// Verifies `context7.json`, `docs/docs.json`, `CITATION.cff`, SVG assets, Docs7 page
/// frontmatter, 1:1 `ALL_PROTOCOLS` parity across `docs/protocols/*.md`, and `contrib/datasets/`
/// + `datasets/` contracts.
#[test]
fn test_docs7_context7_citation_and_datasets_contracts() {
    if !is_in_git_repo()
        && [
            "context7.json",
            "docs/docs.json",
            "docs/containers-and-grammars.md",
            "CITATION.cff",
            "datasets/CITATION.cff",
            "docs/protocols",
            "contrib/datasets/Cargo.toml",
            "contrib/datasets/export_parquet.py",
            "contrib/datasets/verify_dataset.py",
            "contrib/datasets/rlvr_reward.py",
        ]
        .iter()
        .any(|required_path| !Path::new(required_path).exists())
    {
        return;
    }
    let context7_raw = fs::read_to_string("context7.json").expect("Missing context7.json");
    let docs_json_raw = fs::read_to_string("docs/docs.json").expect("Missing docs/docs.json");
    let citation_raw = fs::read_to_string("CITATION.cff").expect("Missing CITATION.cff");

    let python_output = Command::new("python3")
        .arg("-c")
        .arg(concat!(
            "import json, sys\n",
            "ctx = json.load(open(sys.argv[1], encoding='utf-8'))\n",
            "doc = json.load(open(sys.argv[2], encoding='utf-8'))\n",
            "assert ctx.get('$schema') == 'https://context7.com/schema/context7.json', 'bad context7 $schema'\n",
            "assert 'docs' in ctx.get('folders', []), 'context7.json must index docs/'\n",
            "excluded_folders = ctx.get('excludeFolders', [])\n",
            "for folder in ['datasets', 'contrib', 'node_modules', 'dist', 'wasm-dist', 'pkg', 'wasm']:\n",
            "    assert folder in excluded_folders, f'context7.json must exclude folder {folder}'\n",
            "excluded_files = ctx.get('excludeFiles', [])\n",
            "for excluded_file in ['llms.txt', 'llms-small.txt', 'llms-full.txt', 'CITATION.cff']:\n",
            "    assert excluded_file in excluded_files, f'context7.json must exclude file {excluded_file}'\n",
            "assert doc.get('$schema') == 'https://context7.com/schema/docs7.json', 'bad docs7 $schema'\n",
            "assert doc.get('favicon') == '/favicon.svg', 'docs.json favicon mismatch'\n",
            "logo = doc.get('logo', {})\n",
            "assert logo.get('light') == '/logo.svg' and logo.get('dark') == '/logo.svg', 'docs.json logo mismatch'\n",
            "pages = []\n",
            "for group in doc['navigation']['groups']:\n",
            "    pages.extend(group['pages'])\n",
            "assert len(pages) > 0, 'docs.json navigation must contain pages'\n",
            "for slug in pages:\n",
            "    print(slug)\n",
        ))
        .args(["context7.json", "docs/docs.json"])
        .output()
        .expect("invoke python3 to validate context7.json and docs/docs.json");
    assert!(
        python_output.status.success(),
        "context7.json / docs/docs.json validation failed:\n{}",
        String::from_utf8_lossy(&python_output.stderr)
    );
    assert!(
        context7_raw.contains("https://context7.com/schema/context7.json")
            && docs_json_raw.contains("https://context7.com/schema/docs7.json")
    );
    assert!(
        Path::new("docs/favicon.svg").is_file(),
        "Missing docs/favicon.svg"
    );
    assert!(
        Path::new("docs/logo.svg").is_file(),
        "Missing docs/logo.svg"
    );

    let root_cargo_toml = fs::read_to_string("Cargo.toml")
        .expect("Missing Cargo.toml")
        .replace("\r\n", "\n");
    let exclude_block = root_cargo_toml
        .split_once("\nexclude = [")
        .and_then(|(_, rest)| rest.split_once("\n]"))
        .map(|(body, _)| body)
        .expect("Cargo.toml must declare [package] exclude = [...]");
    assert!(
        exclude_block.contains("\"llms-small.txt\""),
        "Cargo.toml [package] exclude must contain \"llms-small.txt\""
    );
    if is_in_git_repo() {
        assert!(
            Path::new("datasets/protocols.json").is_file(),
            "Missing datasets/protocols.json in git repository"
        );
    }

    let expected_version = env!("CARGO_PKG_VERSION");
    let citation_normalized = citation_raw.replace("\r\n", "\n");
    assert!(
        citation_normalized.contains("cff-version: 1.2.0"),
        "CITATION.cff must declare cff-version: 1.2.0"
    );
    assert!(
        citation_normalized.contains(&format!("version: \"{expected_version}\"")),
        "CITATION.cff version must match Cargo.toml ({expected_version})"
    );
    assert!(
        citation_normalized.contains("license: MIT"),
        "CITATION.cff must declare license: MIT"
    );
    let datasets_citation_raw =
        fs::read_to_string("datasets/CITATION.cff").expect("Missing datasets/CITATION.cff");
    let datasets_citation_normalized = datasets_citation_raw.replace("\r\n", "\n");
    let root_release_date = citation_normalized
        .lines()
        .find(|line| line.trim_start().starts_with("date-released:"))
        .map(str::trim);
    let datasets_release_date = datasets_citation_normalized
        .lines()
        .find(|line| line.trim_start().starts_with("date-released:"))
        .map(str::trim);
    let is_iso_date = |value: &str| {
        let b = value.as_bytes();
        b.len() == 10
            && b[4] == b'-'
            && b[7] == b'-'
            && b.iter()
                .enumerate()
                .all(|(idx, byte)| idx == 4 || idx == 7 || byte.is_ascii_digit())
    };
    fn extract_date(line: Option<&str>) -> Option<&str> {
        line.and_then(|raw| raw.strip_prefix("date-released:"))
            .map(|rest| rest.trim().trim_matches('"'))
    }
    assert!(
        extract_date(root_release_date).is_some_and(is_iso_date),
        "CITATION.cff must declare date-released in YYYY-MM-DD format, got {root_release_date:?}"
    );
    assert_eq!(
        root_release_date, datasets_release_date,
        "CITATION.cff and datasets/CITATION.cff must have matching date-released lines"
    );

    let containers_doc = fs::read_to_string("docs/containers-and-grammars.md")
        .expect("Missing docs/containers-and-grammars.md");
    let expected_dataset_configs: HashSet<&str> = [
        "text_to_frasm",
        "pcap_decompile_and_redact",
        "compiler_dpo_repair",
        "frasm_edit_and_refactor",
        "wire_hex_to_frasm_and_summary",
        "rlvr_verifiable_tasks",
        "eval_benchmark",
    ]
    .into_iter()
    .collect();
    for &cfg_name in &expected_dataset_configs {
        let expected_dir = PathBuf::from(format!("datasets/data/{cfg_name}"));
        assert!(
            expected_dir.is_dir(),
            "Expected real dataset config directory {}",
            expected_dir.display()
        );
        assert!(
            containers_doc.contains(&format!("datasets/data/{cfg_name}")),
            "docs/containers-and-grammars.md must mention datasets/data/{cfg_name}"
        );
    }
    let mut scan_doc = containers_doc.as_str();
    while let Some((_, after_prefix)) = scan_doc.split_once("datasets/data/") {
        let cfg_name: String = after_prefix
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
            .collect();
        assert!(
            !cfg_name.is_empty()
                && expected_dataset_configs.contains(cfg_name.as_str())
                && Path::new(&format!("datasets/data/{cfg_name}")).is_dir(),
            "docs/containers-and-grammars.md mentions non-existent dataset directory 'datasets/data/{cfg_name}'"
        );
        scan_doc = &after_prefix[cfg_name.len()..];
    }

    let slugs_stdout = String::from_utf8(python_output.stdout).expect("UTF-8 page slugs");
    let mut frontmatter_errors = Vec::new();
    for slug in slugs_stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let page_path = PathBuf::from(format!("docs/{slug}.md"));
        if !page_path.is_file() {
            frontmatter_errors.push(format!("Missing Docs7 page {}", page_path.display()));
            continue;
        }
        if let Err(err) = verify_yaml_frontmatter(&page_path) {
            frontmatter_errors.push(err);
        }
    }
    assert!(
        frontmatter_errors.is_empty(),
        "Docs7 page existence / frontmatter errors:\n{}",
        frontmatter_errors.join("\n")
    );

    let mut protocol_files = Vec::new();
    collect_files_with_ext(Path::new("docs/protocols"), "md", &mut protocol_files);
    protocol_files.sort();
    assert!(
        !protocol_files.is_empty(),
        "Expected protocol markdown files under docs/protocols/"
    );

    let meta_by_keyword: HashMap<&'static str, &'static ProtocolMeta> = ALL_PROTOCOLS
        .iter()
        .map(|meta| (meta.keyword, meta))
        .collect();
    let mut seen_protocols = HashSet::new();
    let mut violations = Vec::new();
    let mut total_defaults_count = 0usize;
    for protocol_path in &protocol_files {
        let content = fs::read_to_string(protocol_path)
            .unwrap_or_else(|err| panic!("Failed to read {}: {err}", protocol_path.display()));
        total_defaults_count += check_protocol_registry_parity(
            &content,
            &protocol_path.display().to_string(),
            &meta_by_keyword,
            &mut seen_protocols,
            &mut violations,
        );
    }
    for meta in ALL_PROTOCOLS {
        if !seen_protocols.contains(meta.keyword) {
            violations.push(format!(
                "docs/protocols/*.md missing protocol '{}'",
                meta.keyword
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "docs/protocols/*.md / registry.rs parity violations:\n{}",
        violations.join("\n")
    );
    assert_eq!(
        total_defaults_count, 1175,
        "docs/protocols/*.md must contain 1,175 non-empty '- Defaults:' lines"
    );

    let dataset_cargo = fs::read_to_string("contrib/datasets/Cargo.toml")
        .expect("Missing contrib/datasets/Cargo.toml");
    assert!(
        dataset_cargo.contains(&format!("version = \"{expected_version}\""))
            && dataset_cargo.contains(&format!(
                "frameassembly = {{ path = \"../..\", version = \"{expected_version}\" }}"
            )),
        "contrib/datasets/Cargo.toml must lock version and path dependency to {expected_version}"
    );

    if cfg!(unix) {
        let publish_syntax = Command::new("bash")
            .args(["-n", "contrib/datasets/publish.sh"])
            .output()
            .expect("invoke bash -n on contrib/datasets/publish.sh");
        assert!(
            publish_syntax.status.success(),
            "bash -n failed on contrib/datasets/publish.sh:\n{}",
            String::from_utf8_lossy(&publish_syntax.stderr)
        );
    }

    let py_compile_output = Command::new("python3")
        .env("PYTHONPYCACHEPREFIX", std::env::temp_dir())
        .args([
            "-m",
            "py_compile",
            "contrib/datasets/export_parquet.py",
            "contrib/datasets/verify_dataset.py",
            "contrib/datasets/rlvr_reward.py",
        ])
        .output()
        .expect("invoke python3 -m py_compile on contrib/datasets/*.py");
    assert!(
        py_compile_output.status.success(),
        "python3 -m py_compile failed on contrib/datasets/*.py:\n{}",
        String::from_utf8_lossy(&py_compile_output.stderr)
    );

    let verify_output = Command::new("python3")
        .arg("contrib/datasets/verify_dataset.py")
        .output()
        .expect("invoke python3 contrib/datasets/verify_dataset.py");
    assert!(
        verify_output.status.success(),
        "contrib/datasets/verify_dataset.py failed:\n{}\n{}",
        String::from_utf8_lossy(&verify_output.stdout),
        String::from_utf8_lossy(&verify_output.stderr)
    );
}

/// Verifies `[a-z0-9]+` lexer tokens, `src/parser/` `Token::*` wiring, and TextMate keyword sync.
#[test]
fn test_lexer_parser_and_textmate_keyword_sync() {
    let lexer_src = fs::read_to_string("src/lexer/mod.rs").expect("Missing src/lexer/mod.rs");
    let keywords_src =
        fs::read_to_string("src/lexer/keywords.rs").expect("Missing src/lexer/keywords.rs");
    assert!(
        !lexer_src.contains("ignore(ascii_case)"),
        "src/lexer/mod.rs must not use ignore(ascii_case)"
    );
    assert!(
        !keywords_src.contains("ignore(ascii_case)"),
        "src/lexer/keywords.rs must not use ignore(ascii_case)"
    );
    // Include `\"` for `Token::StringLit`'s opening-quote delimiter (`#[token("\"", lex_string_lit)]`).
    let punct: HashSet<&str> = ["{", "}", "(", ")", "->", "<-", ",", "..", "/", r#"\""#]
        .into_iter()
        .collect();
    let mut keywords = HashSet::new();
    let mut keyword_order = Vec::new();
    let mut variants = HashSet::new();
    let mut in_enum = false;
    let mut in_builtin_table = false;

    for line in keywords_src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("pub(crate) const BUILTIN_KEYWORDS:") {
            in_builtin_table = true;
            continue;
        }
        if in_builtin_table {
            if trimmed == "];" {
                in_builtin_table = false;
                continue;
            }
            for item in trimmed.split('"').skip(1).step_by(2) {
                assert!(
                    !item.is_empty()
                        && item.chars().next().unwrap().is_ascii_lowercase()
                        && item
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        && item != "loop",
                    "Invalid lexer keyword '{item}' in src/lexer/keywords.rs"
                );
                assert!(
                    keywords.insert(item.to_string()),
                    "Duplicate lexer keyword '{item}' in BUILTIN_KEYWORDS"
                );
                keyword_order.push(item.to_string());
            }
        }
    }
    assert!(
        keyword_order.windows(2).all(|pair| pair[0] < pair[1]),
        "BUILTIN_KEYWORDS in src/lexer/keywords.rs must be strictly sorted and unique"
    );

    for line in lexer_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#[token(\"") {
            // Skip backslash-escaped characters so `#[token("\"", ...)]` does not truncate at `\"`.
            let bytes = rest.as_bytes();
            let mut i = 0;
            let mut end_idx = None;
            while let Some(&b) = bytes.get(i) {
                match b {
                    b'\\' => i += 2,
                    b'"' => {
                        end_idx = Some(i);
                        break;
                    }
                    _ => i += 1,
                }
            }
            if let Some(end_idx) = end_idx
                && let Some(tok) = rest.get(..end_idx)
                && !punct.contains(tok)
            {
                assert!(
                    !tok.is_empty()
                        && tok.chars().next().unwrap().is_ascii_lowercase()
                        && tok
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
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
            let name = rhs
                .split('(')
                .next()
                .unwrap_or("")
                .trim_end_matches(',')
                .trim();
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
        assert!(
            all_parser_src.contains(&pat),
            "src/parser/ missing wiring for {pat}"
        );
    }

    let tm_path = "frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json";
    if is_in_git_repo() || Path::new(tm_path).is_file() {
        let tm_json = fs::read_to_string(tm_path).expect("Missing frameassembly.tmLanguage.json");
        for keyword in &keywords {
            assert!(
                tm_json.contains(keyword.as_str()),
                "frameassembly.tmLanguage.json missing '{keyword}'"
            );
        }
    }
    for reg_kw in STRUCTURAL_KEYWORDS
        .iter()
        .chain(TIME_UNITS.iter())
        .chain(UNIVERSAL_MODIFIERS.iter())
        .chain(SNMP_VALUE_KEYWORDS.iter())
        .copied()
        .chain(
            ALL_PROTOCOLS
                .iter()
                .flat_map(|m| core::iter::once(m.keyword).chain(m.modifiers.iter().copied())),
        )
    {
        assert!(
            keywords.contains(reg_kw),
            "registry.rs keyword '{reg_kw}' missing from lexer"
        );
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
    let keywords: Vec<&str> = kw_line.split('"').skip(1).step_by(2).collect();
    assert!(
        (1..=5).contains(&keywords.len()) && keywords.iter().all(|k| k.len() <= 20 && k.is_ascii()),
        "Cargo.toml keywords must have 1..=5 ASCII items of <= 20 chars: {keywords:?}"
    );

    let root_lock = fs::read_to_string("Cargo.lock")
        .expect("Missing Cargo.lock")
        .replace("\r\n", "\n");
    assert!(root_lock.contains(&format!("name = \"frameassembly\"\nversion = \"{ver}\"\n")));

    let in_git_repo = is_in_git_repo();
    let wasm_cargo_path = "frameassembly-wasm/Cargo.toml";
    if in_git_repo || Path::new(wasm_cargo_path).is_file() {
        let wasm_cargo = fs::read_to_string(wasm_cargo_path).expect("Missing wasm Cargo.toml");
        assert!(
            wasm_cargo.contains(&format!("version = \"{ver}\""))
                && wasm_cargo.contains(&format!("path = \"..\", version = \"{ver}\"")),
            "frameassembly-wasm/Cargo.toml must lock version {ver}"
        );
    }
    for pkg in [
        "frameassembly-wasm/package.json",
        "frameassembly-vscode/package.json",
    ] {
        if in_git_repo || Path::new(pkg).is_file() {
            let json = fs::read_to_string(pkg).unwrap_or_else(|err| panic!("Missing {pkg}: {err}"));
            assert!(
                json.contains(&format!("\"version\": \"{ver}\"")),
                "{pkg} version mismatch"
            );
        }
    }
}

/// Verifies VS Code PNG/JSON/snippets, MIME XML `lex()`, NUL/link hygiene, `.gitignore`, and `bash -n`.
#[test]
fn test_vscode_mime_nul_and_gitignore_sanity() {
    let in_git_repo = is_in_git_repo();
    let json_files = [
        "frameassembly-wasm/package.json",
        "frameassembly-vscode/package.json",
        "frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json",
        "frameassembly-vscode/snippets/frameassembly.json",
    ];
    let mime_xml_path = "contrib/mime/text-vnd.frameassembly.xml";
    let has_excluded_ide_files = Path::new("frameassembly-vscode/icon.png").is_file()
        && json_files.iter().all(|path| Path::new(path).is_file())
        && Path::new(mime_xml_path).is_file();

    if in_git_repo || has_excluded_ide_files {
        let icon = fs::read("frameassembly-vscode/icon.png").expect("Missing VS Code icon.png");
        assert_eq!(
            &icon[..8],
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
        );
        let width = u32::from_be_bytes([icon[16], icon[17], icon[18], icon[19]]);
        let height = u32::from_be_bytes([icon[20], icon[21], icon[22], icon[23]]);
        assert_eq!((width, height), (256, 256), "icon.png must be 256x256");

        for json_file in json_files {
            assert!(
                Path::new(json_file).exists(),
                "Missing required JSON file {json_file}"
            );
        }
        let vscode_pkg = fs::read_to_string("frameassembly-vscode/package.json").unwrap();
        assert!(
            vscode_pkg.contains("\"snippets\"")
                && vscode_pkg.contains("snippets/frameassembly.json"),
            "frameassembly-vscode/package.json must contribute snippets/frameassembly.json"
        );
        let python_status = Command::new("python3")
            .arg("-c")
            .arg("import json, sys, xml.etree.ElementTree as ET; [json.load(open(p, encoding='utf-8')) for p in sys.argv[1:-1]]; ET.parse(sys.argv[-1])")
            .args(json_files)
            .arg(mime_xml_path)
            .status()
            .expect("invoke python3 JSON/XML validator");
        assert!(
            python_status.success(),
            "JSON or MIME XML schema parse failed"
        );

        let xml_text = fs::read_to_string(mime_xml_path).unwrap();
        let mut magic_tokens = 0usize;
        for line in xml_text.lines() {
            if let Some((_, after)) = line.split_once("value=\"")
                && let Some((val, _)) = after.split_once('"')
            {
                let token_text = val.replace("&#x09;", "\t");
                let lexed = lex(token_text.trim()).expect("MIME magic token must lex");
                assert!(lexed.len() == 1 && !matches!(lexed[0].0, Token::Ident(_)));
                magic_tokens += 1;
            }
        }
        assert!(
            magic_tokens >= 12,
            "Expected >= 12 MIME magic tokens, got {magic_tokens}"
        );
    }

    let mut rs_files = Vec::new();
    for dir in ["src", "frameassembly-wasm/src", "tests"] {
        collect_files_with_ext(Path::new(dir), "rs", &mut rs_files);
    }
    for path in &rs_files {
        assert!(
            !fs::read(path).unwrap().contains(&0),
            "NUL byte in {}",
            path.display()
        );
    }
    let mut doc_targets: Vec<PathBuf> = vec![PathBuf::from("README.md")];
    for excluded_doc in [
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
        "contrib/datasets/README.md",
        "datasets/README.md",
        ".github/SECURITY.md",
        "llms.txt",
        "llms-small.txt",
        "llms-full.txt",
        "context7.json",
        "docs/docs.json",
        "CITATION.cff",
    ] {
        let excluded_path = PathBuf::from(excluded_doc);
        if in_git_repo || excluded_path.is_file() {
            doc_targets.push(excluded_path);
        }
    }
    collect_files_with_ext(Path::new("docs"), "md", &mut doc_targets);
    for doc in &doc_targets {
        let bytes = fs::read(doc).unwrap_or_else(|err| panic!("Missing {}: {err}", doc.display()));
        assert!(!bytes.contains(&0), "NUL byte in {}", doc.display());
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|err| panic!("Non-UTF-8 doc {}: {err}", doc.display()));
        assert!(
            !text.contains("](.agents/")
                && !text.contains("](../.agents/")
                && !text.contains("](../../.agents/")
                && !text.contains("](../../../.agents/"),
            "{} must not link gitignored .agents/",
            doc.display()
        );
    }

    let gitignore = fs::read_to_string(".gitignore").expect("Missing .gitignore");
    for pattern in [
        ".agents/",
        "frameassembly-vscode/wasm/",
        "wasm-dist/",
        "*.vsix",
        "temp/",
        "*.pcap",
        "*.pcapng",
        "contrib/datasets/target/",
        "*.parquet",
        "frameassembly-ai-dataset-*.zip",
    ] {
        assert!(
            gitignore.lines().any(|line| line.trim() == pattern),
            ".gitignore missing '{pattern}'"
        );
    }

    if cfg!(unix) {
        for script in [
            "install.sh",
            "contrib/packaging/apt/build-deb.sh",
            "contrib/packaging/update-checksums.sh",
        ] {
            if in_git_repo || Path::new(script).is_file() {
                let output = Command::new("bash")
                    .arg("-n")
                    .arg(script)
                    .output()
                    .expect("run bash -n");
                assert!(output.status.success(), "bash -n failed on {script}");
            }
        }
    }
}

/// Scans all registered protocol modifiers for broad sensitive-field names and asserts every hit
/// is either detected by `scan_confidential_inventory` or listed in the documented non-secret allowlist.
#[test]
fn test_registry_sensitive_modifier_confidential_coverage_contract() {
    use frameassembly::reverse::confidential::scan_confidential_inventory;

    const SENSITIVE_MODS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "authkey",
        "privkey",
        "apikey",
        "community",
        "engineid",
        "serverkey",
        "passphrase",
    ];
    // Explicitly documented non-secret numeric/structural modifiers matching broad audit names.
    const NON_SECRET_ALLOWLIST: &[(&str, &str)] = &[("snmp1", "engineid"), ("snmp2", "engineid")];

    let mut uncovered = Vec::new();
    for meta in ALL_PROTOCOLS {
        for &modifier in meta.modifiers {
            if !SENSITIVE_MODS.contains(&modifier) {
                continue;
            }
            if NON_SECRET_ALLOWLIST.contains(&(meta.keyword, modifier)) {
                continue;
            }
            let sample_val = match (meta.keyword, modifier) {
                ("rrcp" | "rldp", "authkey") => "0x1234",
                ("ts2", "privkey") | ("foe", "password") => "135792468",
                ("snmp3", "engineid") => "\"80001f8880abcdef12\"",
                ("derp", "serverkey") => "\"01020304050607080102030405060708\"",
                _ => "\"SuperSecretValue1234\"",
            };
            let snippet = format!(
                "host h1 {{ ip 10.0.0.1 mac 02:00:00:00:00:01 }}\n\
                 host h2 {{ ip 10.0.0.2 mac 02:00:00:00:00:02 }}\n\
                 compile {{ h1 -> h2 {} {modifier} {sample_val} }}\n",
                meta.keyword
            );
            let Ok(inv) = scan_confidential_inventory(&snippet) else {
                uncovered.push(format!("{} {modifier} (lex failed)", meta.keyword));
                continue;
            };
            if inv.credentials_count == 0
                && inv.names_and_ids_count == 0
                && inv.mac_and_l2_count == 0
                && inv.payloads_and_bodies_count == 0
            {
                uncovered.push(format!("{} {modifier}", meta.keyword));
            }
        }
    }
    assert!(
        uncovered.is_empty(),
        "Uncovered sensitive modifiers in confidential.rs:\n{}",
        uncovered.join("\n")
    );
}

//! Behavioral repository contracts: Gate 3 documented `.frasm` block compilation, Gate 4
//! 6-way lexer/parser/grammar/TextMate lockstep, NUL/link/channel hygiene, 4-manifest version
//! lockstep, MIME/magic/packaging sanity, VS Code read-only sandbox, and CI workflow guards.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use frameassembly::backend::compile_program;
use frameassembly::lexer::{Token, lex};
use frameassembly::parser::{parse_program, validate_semantics};

use super::common::TempDir;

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

/// Recursively copies directory trees for isolated packaging script tests.
fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create destination directory");
    for entry in fs::read_dir(src).expect("read source directory") {
        let entry = entry.expect("read directory entry");
        let file_type = entry.file_type().expect("read file type");
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy file");
        }
    }
}

/// Executes `bash -n` on `script_path` on Unix hosts to validate shell syntax.
fn verify_bash_syntax(script_path: &Path) {
    if !cfg!(unix) {
        return;
    }
    assert!(
        script_path.exists(),
        "Expected shell script '{}' to exist",
        script_path.display()
    );
    let output = Command::new("bash")
        .arg("-n")
        .arg(script_path)
        .output()
        .unwrap_or_else(|err| {
            panic!(
                "Failed to execute bash -n on '{}': {err}",
                script_path.display()
            )
        });
    assert!(
        output.status.success(),
        "Shell script '{}' failed syntax validation via 'bash -n':\n{}",
        script_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Extracts and compiles all fenced ````frameassembly` and ````frasm` blocks containing `host `
/// and `compile` in `path`.
fn verify_fasm_blocks_in_file(path: &Path) -> Result<usize, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let is_rs = path.extension().and_then(|s| s.to_str()) == Some("rs");
    let mut in_block = false;
    let mut current_block = String::new();
    let mut block_start_line = 0usize;
    let mut compiled = 0usize;

    for (idx, line) in content.lines().enumerate() {
        let stripped = if is_rs {
            line.trim_start()
                .strip_prefix("//! ")
                .or_else(|| line.trim_start().strip_prefix("//!"))
                .or_else(|| line.trim_start().strip_prefix("/// "))
                .or_else(|| line.trim_start().strip_prefix("///"))
                .unwrap_or(line)
        } else {
            line
        };
        let trimmed = stripped.trim();

        if !in_block && (trimmed.starts_with("```frameassembly") || trimmed.starts_with("```frasm")) {
            in_block = true;
            current_block.clear();
            block_start_line = idx + 1;
        } else if in_block && trimmed.starts_with("```") {
            in_block = false;
            let snippet = current_block.trim();
            let snippet_lower = snippet.to_ascii_lowercase();
            if snippet_lower.contains("host ") && snippet_lower.contains("compile") {
                let prog = parse_program(snippet).map_err(|e| {
                    format!(
                        "{}:{}: Fenced .frasm block failed to parse: {:?}",
                        path.display(),
                        block_start_line,
                        e
                    )
                })?;
                validate_semantics(&prog, snippet).map_err(|e| {
                    format!(
                        "{}:{}: Fenced .frasm block failed semantic validation: {:?}",
                        path.display(),
                        block_start_line,
                        e
                    )
                })?;
                compile_program(&prog).map_err(|e| {
                    format!(
                        "{}:{}: Fenced .frasm block failed wire compilation: {}",
                        path.display(),
                        block_start_line,
                        e
                    )
                })?;
                compiled += 1;
            }
        } else if in_block {
            current_block.push_str(stripped);
            current_block.push('\n');
        }
    }

    Ok(compiled)
}

/// Extracts all built-in `#[token("...")]` keyword literals from `src/lexer/mod.rs`, enforcing
/// strict `[a-z0-9]+` lowercase tokens (zero `ignore(ascii_case)`, zero `loop`).
fn extract_lexer_lowercase_keywords() -> HashSet<String> {
    let lexer_src = fs::read_to_string("src/lexer/mod.rs").expect("Failed to read src/lexer/mod.rs");
    assert!(
        !lexer_src.contains("ignore(ascii_case)"),
        "src/lexer/mod.rs must not use ignore(ascii_case)"
    );
    let punct: HashSet<&str> = ["{", "}", "(", ")", "->", "<-", ","].into_iter().collect();
    let mut keywords = HashSet::new();
    for line in lexer_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#[token(\"")
            && let Some(end_idx) = rest.find('"')
        {
            let tok = &rest[..end_idx];
            if punct.contains(tok) {
                continue;
            }
            assert!(
                !tok.is_empty()
                    && tok.chars().next().unwrap().is_ascii_lowercase()
                    && tok.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "Built-in keyword in src/lexer/mod.rs must be strict [a-z0-9]+, found '{tok}'"
            );
            assert_ne!(tok, "loop", "Removed 'loop' token must not exist in src/lexer/mod.rs");
            keywords.insert(tok.to_string());
        }
    }
    keywords
}

/// Extracts all `Token` enum variant identifiers from `src/lexer/mod.rs`.
fn extract_lexer_token_variants() -> HashSet<String> {
    let lexer_src = fs::read_to_string("src/lexer/mod.rs").expect("Failed to read src/lexer/mod.rs");
    let mut variants = HashSet::new();
    let mut in_enum = false;
    for line in lexer_src.lines() {
        let s = line.trim();
        if s.starts_with("pub enum Token") {
            in_enum = true;
            continue;
        }
        if in_enum && s == "}" {
            break;
        }
        if !in_enum || s.starts_with("//") {
            continue;
        }
        let after_attr = if let Some((_, rhs)) = s.rsplit_once(']') {
            rhs.trim()
        } else {
            s
        };
        let name = after_attr
            .split('(')
            .next()
            .unwrap_or("")
            .trim_end_matches(',')
            .trim();
        if !name.is_empty() && name.chars().next().unwrap().is_ascii_uppercase() {
            variants.insert(name.to_string());
        }
    }
    variants
}

/// Verifies every RHS non-terminal referenced in `grammar.ebnf` is defined on the LHS (`program`).
fn verify_ebnf_non_terminal_resolution(ebnf: &str) {
    let chars: Vec<char> = ebnf.chars().collect();
    let mut no_comments = String::with_capacity(ebnf.len());
    let mut idx = 0;
    let mut in_comment = false;
    while idx < chars.len() {
        if !in_comment && idx + 1 < chars.len() && chars[idx] == '(' && chars[idx + 1] == '*' {
            in_comment = true;
            idx += 2;
        } else if in_comment && idx + 1 < chars.len() && chars[idx] == '*' && chars[idx + 1] == ')' {
            in_comment = false;
            idx += 2;
        } else if !in_comment {
            no_comments.push(chars[idx]);
            idx += 1;
        } else {
            idx += 1;
        }
    }

    let mut stmts = Vec::new();
    let mut cur = String::new();
    let (mut in_dq, mut in_sq, mut in_q) = (false, false, false);
    for ch in no_comments.chars() {
        if ch == '"' && !in_sq && !in_q {
            in_dq = !in_dq;
            cur.push(ch);
        } else if ch == '\'' && !in_dq && !in_q {
            in_sq = !in_sq;
            cur.push(ch);
        } else if ch == '?' && !in_dq && !in_sq {
            in_q = !in_q;
            cur.push(ch);
        } else if ch == ';' && !in_dq && !in_sq && !in_q {
            stmts.push(cur.clone());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }

    let mut defined_lhs = HashSet::new();
    let mut rhs_non_terminals = Vec::new();
    for stmt in &stmts {
        if let Some((lhs, rhs)) = stmt.split_once('=') {
            let lhs_name = lhs.trim();
            if !lhs_name.is_empty() {
                defined_lhs.insert(lhs_name.to_string());
            }
            let (mut r_dq, mut r_sq, mut r_q) = (false, false, false);
            let mut cleaned = String::new();
            for ch in rhs.chars() {
                if ch == '"' && !r_sq && !r_q {
                    r_dq = !r_dq;
                    cleaned.push(' ');
                } else if ch == '\'' && !r_dq && !r_q {
                    r_sq = !r_sq;
                    cleaned.push(' ');
                } else if ch == '?' && !r_dq && !r_sq {
                    r_q = !r_q;
                    cleaned.push(' ');
                } else if !r_dq && !r_sq && !r_q {
                    if ch.is_ascii_alphanumeric() || ch == '_' {
                        cleaned.push(ch);
                    } else {
                        cleaned.push(' ');
                    }
                }
            }
            for word in cleaned.split_whitespace() {
                if word.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                    rhs_non_terminals.push(word.to_string());
                }
            }
        }
    }

    assert!(defined_lhs.contains("program"), "grammar.ebnf must define 'program' entrypoint");
    for referenced in &rhs_non_terminals {
        assert!(
            defined_lhs.contains(referenced),
            "Undefined EBNF non-terminal '{referenced}' in grammar.ebnf"
        );
    }
}

/// Verifies every RHS non-terminal referenced in `frameassembly.gbnf` is defined on the LHS (`root`).
fn verify_gbnf_non_terminal_resolution(gbnf: &str) {
    let mut defined_lhs = HashSet::new();
    let mut rhs_non_terminals = Vec::new();
    for line in gbnf.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rhs = if let Some((lhs, rhs_part)) = trimmed.split_once("::=") {
            defined_lhs.insert(lhs.trim().to_string());
            rhs_part
        } else {
            trimmed
        };
        let (mut in_quotes, mut in_brackets, mut escaped) = (false, false, false);
        let mut cleaned = String::new();
        for ch in rhs.chars() {
            if escaped {
                escaped = false;
                cleaned.push(' ');
            } else if ch == '\\' && (in_quotes || in_brackets) {
                escaped = true;
                cleaned.push(' ');
            } else if ch == '"' && !in_brackets {
                in_quotes = !in_quotes;
                cleaned.push(' ');
            } else if !in_quotes && ch == '[' {
                in_brackets = true;
                cleaned.push(' ');
            } else if !in_quotes && ch == ']' {
                in_brackets = false;
                cleaned.push(' ');
            } else if !in_quotes && !in_brackets && (ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
                cleaned.push(ch);
            } else {
                cleaned.push(' ');
            }
        }
        for word in cleaned.split_whitespace() {
            if word.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                rhs_non_terminals.push(word.to_string());
            }
        }
    }

    assert!(defined_lhs.contains("root"), "frameassembly.gbnf must define 'root' entrypoint");
    for referenced in &rhs_non_terminals {
        assert!(
            defined_lhs.contains(referenced),
            "Undefined GBNF non-terminal '{referenced}' in frameassembly.gbnf"
        );
    }
}

/// Gate 3: Compiles every fenced ````frameassembly` / ````frasm` block across docs, AI guides,
/// `src/lib.rs`, `src/ast/mod.rs`, and `contrib/` READMEs via parser + semantics + wire compiler.
#[test]
fn test_gate3_documented_fasm_blocks_compile() {
    let files = [
        "README.md",
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "llms.txt",
        "llms-full.txt",
        ".github/copilot-instructions.md",
        "src/lib.rs",
        "src/ast/mod.rs",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
    ];

    let mut total_compiled_blocks = 0usize;
    let mut errors = Vec::new();
    for file in files {
        match verify_fasm_blocks_in_file(Path::new(file)) {
            Ok(n) => total_compiled_blocks += n,
            Err(e) => errors.push(e),
        }
    }

    assert!(
        errors.is_empty(),
        "Fenced .frasm code block compilation errors:\n{}",
        errors.join("\n")
    );
    assert!(
        total_compiled_blocks >= 1,
        "Expected at least 1 compiled .frasm block, found {total_compiled_blocks}"
    );
}

/// Gate 4: Verifies 6-way lexer, parser, EBNF/GBNF/Lark grammar, and TextMate lockstep plus
/// automated RHS non-terminal resolution in `grammar.ebnf` and `frameassembly.gbnf`.
#[test]
fn test_gate4_six_way_grammar_and_parser_lockstep() {
    let keywords = extract_lexer_lowercase_keywords();
    assert!(
        keywords.len() >= 1100,
        "Expected at least 1100 strict-lowercase lexer tokens, found {}",
        keywords.len()
    );

    let ebnf = fs::read_to_string("grammar.ebnf").expect("Missing grammar.ebnf");
    let gbnf = fs::read_to_string("frameassembly.gbnf").expect("Missing frameassembly.gbnf");
    let lark = fs::read_to_string("frameassembly.lark").expect("Missing frameassembly.lark");
    let tm_json = fs::read_to_string("frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json")
        .expect("Missing frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json");

    for (g_name, g_src) in [
        ("grammar.ebnf", &ebnf),
        ("frameassembly.gbnf", &gbnf),
        ("frameassembly.lark", &lark),
    ] {
        assert!(
            !g_src.contains("\"loop\"") && !g_src.contains("\"LOOP\""),
            "{g_name} must not contain removed loop keyword"
        );
    }
    assert!(
        lark.contains("str_or_ident:") && lark.contains("contextual_keyword"),
        "frameassembly.lark str_or_ident must union contextual_keyword"
    );

    let mut parser_files = Vec::new();
    collect_files_with_ext(Path::new("src/parser"), "rs", &mut parser_files);
    let mut all_parser_src = String::new();
    for pf in &parser_files {
        all_parser_src.push_str(&fs::read_to_string(pf).expect("Failed to read parser file"));
        all_parser_src.push('\n');
    }

    let mut missing = Vec::new();
    for variant in extract_lexer_token_variants() {
        let pat = format!("Token::{variant}");
        if !all_parser_src.contains(&pat) {
            missing.push(format!("src/parser/ missing wiring for {pat}"));
        }
    }

    for kw in &keywords {
        let quoted = format!("\"{kw}\"");
        if !ebnf.contains(&quoted) {
            missing.push(format!("grammar.ebnf missing {quoted}"));
        }
        if !gbnf.contains(&quoted) {
            missing.push(format!("frameassembly.gbnf missing {quoted}"));
        }
        if !lark.contains(&quoted) {
            missing.push(format!("frameassembly.lark missing {quoted}"));
        }
        if !tm_json.contains(kw.as_str()) {
            missing.push(format!("frameassembly.tmLanguage.json missing {kw}"));
        }
    }

    assert!(
        missing.is_empty(),
        "Six-way grammar & parser lockstep violations:\n{}",
        missing.join("\n")
    );

    verify_ebnf_non_terminal_resolution(&ebnf);
    verify_gbnf_non_terminal_resolution(&gbnf);
}

/// Verifies zero `0x00` NUL bytes across sources/docs, zero dead links to `.agents/`, proper
/// `.gitignore` ignores for `.agents/`/`wasm/`/`*.vsix`, and zero training/slogan/branding leaks.
#[test]
fn test_repo_nul_bytes_and_dot_agents_link_hygiene() {
    let mut rs_files = Vec::new();
    collect_files_with_ext(Path::new("src"), "rs", &mut rs_files);
    collect_files_with_ext(Path::new("frameassembly-wasm/src"), "rs", &mut rs_files);
    collect_files_with_ext(Path::new("tests"), "rs", &mut rs_files);
    for rs_path in &rs_files {
        let bytes = fs::read(rs_path).expect("read .rs source");
        assert!(!bytes.contains(&0), "NUL byte found in {}", rs_path.display());
    }

    let tracked_text_files = [
        "README.md",
        "install.sh",
        "install.ps1",
        "AGENTS.md",
        "CLAUDE.md",
        ".github/copilot-instructions.md",
        ".github/SECURITY.md",
        "llms.txt",
        "llms-full.txt",
        "grammar.ebnf",
        "frameassembly.gbnf",
        "frameassembly.lark",
        "Cargo.toml",
        "frameassembly-wasm/Cargo.toml",
        "frameassembly-wasm/README.md",
        "frameassembly-wasm/package.json",
        "frameassembly-vscode/README.md",
        "frameassembly-vscode/package.json",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
    ];
    for file in tracked_text_files {
        let bytes = fs::read(file).unwrap_or_else(|e| panic!("Failed to read {file}: {e}"));
        assert!(!bytes.contains(&0), "NUL byte found in {file}");
    }

    for doc in [
        "AGENTS.md",
        "CLAUDE.md",
        ".github/copilot-instructions.md",
        "README.md",
        "frameassembly-vscode/README.md",
        "frameassembly-wasm/README.md",
        "contrib/completions/README.md",
        "contrib/packaging/README.md",
        "llms.txt",
        "llms-full.txt",
    ] {
        let text = fs::read_to_string(doc).unwrap_or_else(|e| panic!("Missing {doc}: {e}"));
        assert!(
            !text.contains("](.agents/") && !text.contains("](../.agents/"),
            "{doc} must not link gitignored .agents/"
        );
    }

    let gitignore = fs::read_to_string(".gitignore").expect("Missing .gitignore");
    for pattern in [".agents/", "frameassembly-vscode/wasm/", "wasm-dist/", "*.vsix"] {
        assert!(
            gitignore.lines().any(|l| l.trim() == pattern),
            ".gitignore must ignore '{pattern}'"
        );
    }

    let readme = fs::read_to_string("README.md").expect("Missing README.md");
    for tag in ["// PROMPT:", "// TOKENS:", "// INSTRUCTION:"] {
        assert!(!readme.contains(tag), "README.md must not leak {tag}");
    }

    let llms_full = fs::read_to_string("llms-full.txt").expect("Missing llms-full.txt");
    for leaked in ["file_lock.sh", "PreToolUse", "// PROMPT:"] {
        assert!(
            !llms_full.contains(leaked),
            "llms-full.txt must not leak '{leaked}'"
        );
    }

    let banned_phrases = [
        concat!("packets", " as code"),
        concat!("packets", "-as-code"),
        concat!("packet", " as code"),
        concat!("packet", "-as-code"),
        "packet studio",
        concat!("frame", " ", "assembly"),
        concat!("zero-", "dependency"),
    ];
    for path in [
        "README.md",
        "Cargo.toml",
        "src/lib.rs",
        "src/main.rs",
        "assets/FrameAssembly_logo.svg",
        "llms.txt",
        "llms-full.txt",
        ".github/SECURITY.md",
        ".github/ISSUE_TEMPLATE/config.yml",
        "frameassembly-vscode/README.md",
        "frameassembly-vscode/package.json",
        "frameassembly-wasm/README.md",
        "frameassembly-wasm/package.json",
        "contrib/packaging/README.md",
    ] {
        let lower = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read {path}: {e}"))
            .to_ascii_lowercase();
        for phrase in banned_phrases {
            assert!(
                !lower.contains(phrase),
                "Found banned phrase '{phrase}' in {path}"
            );
        }
    }
}

/// Verifies `AGENTS.md` size cap, `llms.txt` / `llms-full.txt` index/context contracts, root
/// `README.md` H1 + hobby/best-effort notice + channel boundaries, `.github/SECURITY.md`, issue
/// templates, and absence of stray/unwanted files.
#[test]
fn test_docs_llms_and_channel_boundaries() {
    let ver = env!("CARGO_PKG_VERSION");

    let agents_md = fs::read_to_string("AGENTS.md").expect("Missing AGENTS.md");
    assert!(
        agents_md.len() <= 24_000,
        "AGENTS.md must remain <= 24,000 bytes (got {})",
        agents_md.len()
    );
    for guide in ["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"] {
        let src = fs::read_to_string(guide).expect("Missing AI guide");
        assert!(
            src.contains("https://frameassembly-lang.dev/"),
            "{guide} must link https://frameassembly-lang.dev/"
        );
    }

    let llms_txt = fs::read_to_string("llms.txt").expect("Missing llms.txt");
    let llms_txt_lower = llms_txt.to_ascii_lowercase();
    let llms_lines = llms_txt.lines().count();
    assert!(
        llms_lines < 512
            && llms_txt.len() < 25_000
            && llms_txt.contains(ver)
            && llms_txt.contains("https://frameassembly-lang.dev/")
            && llms_txt.contains("https://frameassembly-lang.dev/learn")
            && llms_txt.contains("cargo install frameassembly"),
        "llms.txt must stay < 512 lines ({llms_lines}), < 25,000 B ({}), and include {ver}, homepage, learn portal, and cargo install",
        llms_txt.len()
    );
    assert!(
        !llms_txt_lower.contains(concat!("docs.", "rs"))
            && !llms_txt_lower.contains(concat!("docs", "rs")),
        "llms.txt must not reference banned Rust API docs host"
    );

    let llms_full = fs::read_to_string("llms-full.txt").expect("Missing llms-full.txt");
    let llms_full_lower = llms_full.to_ascii_lowercase();
    assert!(
        llms_full.len() < 1_500_000,
        "llms-full.txt must stay < 1,500,000 B (got {})",
        llms_full.len()
    );
    assert!(
        !llms_full.contains("\n  LOOP ") && !llms_full.contains("\nLOOP "),
        "llms-full.txt must not contain legacy LOOP blocks"
    );
    assert!(
        !llms_full_lower.contains(concat!("docs.", "rs"))
            && !llms_full_lower.contains(concat!("docs", "rs")),
        "llms-full.txt must not reference banned Rust API docs host"
    );
    for req in [
        ver,
        "https://frameassembly-lang.dev/",
        "https://frameassembly-lang.dev/learn",
        "frameassembly show",
        "frameassembly reverse",
        "frameassembly update",
    ] {
        assert!(
            llms_full.contains(req),
            "llms-full.txt missing required marker '{req}'"
        );
    }

    let readme = fs::read_to_string("README.md").expect("Missing README.md");
    let readme_lower = readme.to_ascii_lowercase();
    assert!(
        readme.starts_with("# FrameAssembly"),
        "Root README.md must start with '# FrameAssembly'"
    );
    assert!(
        readme_lower.contains("hobby project") && readme_lower.contains("best-effort"),
        "Root README.md must keep hobby project + best-effort notice"
    );
    assert!(
        readme.contains("cargo install frameassembly")
            && readme.contains("https://frameassembly-lang.dev/")
            && readme.contains("https://frameassembly-lang.dev/learn"),
        "Root README.md must feature cargo install frameassembly, https://frameassembly-lang.dev/, and https://frameassembly-lang.dev/learn"
    );
    for forbidden in [
        concat!("docs.", "rs"),
        concat!("docs", "rs"),
        "npm install frameassembly-wasm",
        "brew install",
        "scoop install",
        "scoop bucket",
        concat!("win", "get install"),
        concat!("au", "r.archlinux.org"),
        concat!("yay -s ", "frameassembly"),
        concat!("open-", "vsx.org"),
    ] {
        assert!(
            !readme_lower.contains(forbidden),
            "Root README.md must not promote '{forbidden}'"
        );
    }

    let security_md = fs::read_to_string(".github/SECURITY.md")
        .expect("Missing .github/SECURITY.md")
        .to_ascii_lowercase();
    assert!(
        security_md.contains("hobby project") && security_md.contains("best-effort"),
        ".github/SECURITY.md must keep hobby project + best-effort notice"
    );

    for tmpl in [
        ".github/ISSUE_TEMPLATE/protocol_request.yml",
        ".github/ISSUE_TEMPLATE/decompile_issue.yml",
        ".github/ISSUE_TEMPLATE/ux_and_ai_feedback.yml",
        ".github/ISSUE_TEMPLATE/config.yml",
    ] {
        assert!(Path::new(tmpl).exists(), "Missing issue template: {tmpl}");
    }
    for unwanted in [
        ".github/CONTRIBUTING.md",
        "CONTRIBUTING.md",
        "output.pcap",
        "frameassembly-vscode/vsc-extension-quickstart.md",
    ] {
        assert!(!Path::new(unwanted).exists(), "Unwanted file '{unwanted}' must not exist");
    }
}

/// Verifies 4-manifest version lockstep (`Cargo.toml`, `frameassembly-wasm/{Cargo.toml,package.json}`,
/// `frameassembly-vscode/package.json`) and corresponding `Cargo.lock` pins + Crates.io keyword caps.
#[test]
fn test_four_manifest_version_lockstep_and_cargo_keywords() {
    let ver = env!("CARGO_PKG_VERSION");

    let cargo_toml = fs::read_to_string("Cargo.toml").expect("Missing Cargo.toml");
    let cargo_lower = cargo_toml.to_ascii_lowercase();
    assert!(
        cargo_toml.contains(&format!("version = \"{ver}\""))
            && cargo_toml.contains("homepage = \"https://frameassembly-lang.dev/\"")
            && cargo_toml.contains("documentation = \"https://frameassembly-lang.dev/learn\""),
        "Cargo.toml must declare version {ver}, homepage, and documentation = /learn"
    );
    assert!(
        cargo_toml.contains("\"wasm-dist/\""),
        "Cargo.toml exclude list must include \"wasm-dist/\""
    );
    assert!(
        !cargo_lower.contains(concat!("docs.", "rs"))
            && !cargo_lower.contains(concat!("docs", "rs")),
        "Cargo.toml must not reference banned Rust API docs host"
    );
    let kw_line = cargo_toml
        .lines()
        .find(|l| l.starts_with("keywords = "))
        .expect("Missing keywords in Cargo.toml");
    let kws: Vec<&str> = kw_line.split('"').skip(1).step_by(2).collect();
    assert!(
        (1..=5).contains(&kws.len()) && kws.iter().all(|k| k.len() <= 20 && k.is_ascii()),
        "Cargo.toml keywords must have 1..=5 ASCII items of <= 20 chars: {kws:?}"
    );

    let root_lock = fs::read_to_string("Cargo.lock")
        .expect("Missing Cargo.lock")
        .replace("\r\n", "\n");
    assert!(
        root_lock.contains(&format!("name = \"frameassembly\"\nversion = \"{ver}\"\n")),
        "Cargo.lock must lock frameassembly {ver}"
    );

    let wasm_cargo =
        fs::read_to_string("frameassembly-wasm/Cargo.toml").expect("Missing wasm Cargo.toml");
    let wasm_cargo_lower = wasm_cargo.to_ascii_lowercase();
    assert!(
        wasm_cargo.contains(&format!("version = \"{ver}\""))
            && wasm_cargo.contains(&format!("frameassembly = {{ path = \"..\", version = \"{ver}\" }}"))
            && wasm_cargo.contains("strip = \"symbols\"")
            && wasm_cargo.contains("homepage = \"https://frameassembly-lang.dev/\"")
            && wasm_cargo.contains("documentation = \"https://frameassembly-lang.dev/learn\""),
        "frameassembly-wasm/Cargo.toml must match version {ver}, strip = \"symbols\", homepage, and documentation = /learn"
    );
    assert!(
        !wasm_cargo_lower.contains(concat!("docs.", "rs"))
            && !wasm_cargo_lower.contains(concat!("docs", "rs")),
        "frameassembly-wasm/Cargo.toml must not reference banned Rust API docs host"
    );

    let wasm_lock = fs::read_to_string("frameassembly-wasm/Cargo.lock")
        .expect("Missing wasm Cargo.lock")
        .replace("\r\n", "\n");
    assert!(
        wasm_lock.contains(&format!("name = \"frameassembly-wasm\"\nversion = \"{ver}\"\n"))
            && wasm_lock.contains(&format!("name = \"frameassembly\"\nversion = \"{ver}\"\n")),
        "frameassembly-wasm/Cargo.lock must lock frameassembly-wasm and frameassembly {ver}"
    );

    let wasm_pkg =
        fs::read_to_string("frameassembly-wasm/package.json").expect("Missing wasm package.json");
    assert!(
        wasm_pkg.contains(&format!("\"version\": \"{ver}\""))
            && wasm_pkg.contains("\"homepage\": \"https://frameassembly-lang.dev/\""),
        "frameassembly-wasm/package.json must match version {ver} and homepage"
    );

    let vscode_pkg =
        fs::read_to_string("frameassembly-vscode/package.json").expect("Missing vscode package.json");
    assert!(
        vscode_pkg.contains(&format!("\"version\": \"{ver}\""))
            && vscode_pkg.contains("\"homepage\": \"https://frameassembly-lang.dev/\""),
        "frameassembly-vscode/package.json must match version {ver} and homepage"
    );
}

/// Verifies `frameassembly-vscode` store manifest metadata (`icon.png`, `package.json`, TextMate
/// grammar scope) and confirms `extension.js` stays read-only (no `fs`, `path`, or `child_process`).
#[test]
fn test_vscode_extension_manifest_and_readonly_sandbox() {
    let base_dir = Path::new("frameassembly-vscode");
    let icon_bytes = fs::read(base_dir.join("icon.png")).expect("Missing icon.png");
    assert_eq!(&icon_bytes[..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    let w = u32::from_be_bytes([icon_bytes[16], icon_bytes[17], icon_bytes[18], icon_bytes[19]]);
    let h = u32::from_be_bytes([icon_bytes[20], icon_bytes[21], icon_bytes[22], icon_bytes[23]]);
    assert_eq!((w, h), (256, 256), "icon.png must be 256x256 pixels");

    let pkg_json =
        fs::read_to_string(base_dir.join("package.json")).expect("Missing vscode package.json");
    for req in [
        "\"icon\": \"icon.png\"",
        "\"scopeName\": \"source.frameassembly\"",
        "text/vnd.frameassembly",
        "\"publisher\": \"SteveWinschel\"",
        "\"main\": \"./extension.js\"",
        "\"untrustedWorkspaces\"",
        "\"virtualWorkspaces\"",
        "\"sync-wasm\"",
    ] {
        assert!(pkg_json.contains(req), "vscode package.json missing '{req}'");
    }
    for unwanted in [
        "frameassembly.compileToPcap",
        "frameassembly.showPacketLadder",
        "frameassembly.reversePcap",
        "\"commands\"",
        "\"snippets\"",
        "\"walkthroughs\"",
    ] {
        assert!(!pkg_json.contains(unwanted), "vscode package.json must omit '{unwanted}'");
    }

    let tml = fs::read_to_string(base_dir.join("syntaxes/frameassembly.tmLanguage.json"))
        .expect("Missing frameassembly.tmLanguage.json");
    assert!(tml.contains("\"scopeName\": \"source.frameassembly\""));

    let ext_js = fs::read_to_string(base_dir.join("extension.js")).expect("Missing extension.js");
    for forbidden_import in [
        "require('fs')",
        "require(\"fs\")",
        "require('node:fs')",
        "require(\"node:fs\")",
        "require('fs/promises')",
        "require(\"fs/promises\")",
        "require('path')",
        "require(\"path\")",
        "require('node:path')",
        "require(\"node:path\")",
        "require('child_process')",
        "require(\"child_process\")",
        "require('node:child_process')",
        "require(\"node:child_process\")",
        "execSync",
        "spawnSync",
        "writeFileSync",
        "unlinkSync",
    ] {
        assert!(
            !ext_js.contains(forbidden_import),
            "frameassembly-vscode/extension.js must stay read-only (found '{forbidden_import}')"
        );
    }
}

/// Verifies `contrib/mime/text-vnd.frameassembly.xml` schema and lexer-token validity (plus optional
/// `update-mime-database` + `gio info`), `contrib/magic/frameassembly.magic`, and packaging
/// manifests/scripts (`apt/build-deb.sh`, Homebrew, Scoop, `update-checksums.sh`).
#[test]
fn test_mime_xml_magic_and_contrib_packaging_sanity() {
    let ver = env!("CARGO_PKG_VERSION");

    // 1. Freedesktop MIME XML schema + lexer token verification + live `gio` check
    let xml_text = fs::read_to_string("contrib/mime/text-vnd.frameassembly.xml")
        .expect("Missing MIME XML file");
    for req in [
        "<mime-info",
        "<mime-type type=\"text/vnd.frameassembly\">",
        "<sub-class-of type=\"text/plain\"/>",
        "<glob pattern=\"*.frasm\"",
        "<magic",
    ] {
        assert!(xml_text.contains(req), "MIME XML missing '{req}'");
    }

    let mut matched_tokens = 0usize;
    for line in xml_text.lines() {
        if let Some(pos) = line.find("value=\"") {
            let after = &line[pos + 7..];
            if let Some(end) = after.find('"') {
                let raw_val = after[..end].replace("&#x09;", "\t");
                let token_str = raw_val.trim();
                let lexed = lex(token_str)
                    .unwrap_or_else(|e| panic!("MIME magic token {token_str:?} failed to lex: {e:?}"));
                assert_eq!(
                    lexed.len(),
                    1,
                    "MIME magic token {token_str:?} must lex to a single keyword"
                );
                assert!(
                    !matches!(lexed[0].0, Token::Ident(_)),
                    "MIME magic token {token_str:?} must be a built-in keyword, not Ident"
                );
                matched_tokens += 1;
            }
        }
    }
    assert!(
        matched_tokens >= 12,
        "Expected >= 12 magic token clauses in MIME XML, got {matched_tokens}"
    );

    let py_mime = r#"
import xml.etree.ElementTree as ET, subprocess, shutil, tempfile, os
tree = ET.parse("contrib/mime/text-vnd.frameassembly.xml")
root = tree.getroot()
assert root.tag.endswith("mime-info"), f"Root tag must be mime-info, got {root.tag}"
if shutil.which("update-mime-database") and shutil.which("gio"):
    with tempfile.TemporaryDirectory() as tmp:
        pkg_dir = os.path.join(tmp, "mime", "packages")
        os.makedirs(pkg_dir)
        shutil.copy("contrib/mime/text-vnd.frameassembly.xml", pkg_dir)
        env = os.environ.copy()
        env["XDG_DATA_HOME"] = tmp
        env["XDG_DATA_DIRS"] = f"{tmp}:/usr/local/share:/usr/share"
        subprocess.run(["update-mime-database", os.path.join(tmp, "mime")], env=env, check=True)
        mac_only = os.path.join(tmp, "mac_only_spec")
        with open(mac_only, "w") as f:
            f.write("host sw1 { mac 00:1c:73:aa:bb:01 }\nhost sw2 { mac 00:1c:73:aa:bb:02 }\nflow f(a, b) { a -> b lldp }\ncompile { f(sw1, sw2) }\n")
        r_mac = subprocess.check_output(["gio", "info", "-a", "standard::content-type", mac_only], env=env, text=True)
        assert "standard::content-type: text/vnd.frameassembly" in r_mac, r_mac
        plain = os.path.join(tmp, "NOTES")
        with open(plain, "w") as f:
            f.write("How to build this project on localhost:\nRun make all.\n")
        r_txt = subprocess.check_output(["gio", "info", "-a", "standard::content-type", plain], env=env, text=True)
        assert "text/vnd.frameassembly" not in r_txt, r_txt
"#;
    let status = Command::new("python3")
        .arg("-c")
        .arg(py_mime)
        .status()
        .expect("invoke python3 MIME XML verification");
    assert!(status.success(), "MIME XML parse / gio verification failed");

    // 2. libmagic rules
    let magic = fs::read_to_string("contrib/magic/frameassembly.magic").expect("Missing frameassembly.magic");
    for req in [
        "host",
        "flow",
        "compile",
        "mac",
        "search/2048",
        "text/vnd.frameassembly",
        "!:ext",
        "frasm",
    ] {
        assert!(magic.contains(req), "frameassembly.magic missing '{req}'");
    }

    // 3. Discontinued packaging dirs absent & active Debian/Homebrew/Scoop manifests valid
    for discontinued in [
        concat!("contrib/packaging/", "au", "r"),
        concat!("contrib/packaging/win", "get"),
    ] {
        assert!(!Path::new(discontinued).exists(), "Discontinued dir '{discontinued}' must not exist");
    }
    assert!(Path::new("contrib/packaging/apt/debian/copyright").exists());
    let build_deb = fs::read_to_string("contrib/packaging/apt/build-deb.sh").expect("Missing build-deb.sh");
    for req in [
        "usr/share/mime/packages",
        "text-vnd.frameassembly.xml",
        "usr/share/file/magic",
        "frameassembly.magic",
        "bash-completion/completions",
        "zsh/vendor-completions",
        "fish/vendor_completions.d",
    ] {
        assert!(build_deb.contains(req), "build-deb.sh missing '{req}'");
    }
    verify_bash_syntax(Path::new("contrib/packaging/apt/build-deb.sh"));

    let formula = fs::read_to_string("contrib/packaging/homebrew/Formula/frameassembly.rb")
        .expect("Missing Homebrew formula");
    for req in [
        &format!("version \"{ver}\""),
        "license \"MIT\"",
        "on_macos do",
        "on_linux do",
        "bin.install \"frameassembly\"",
    ] {
        assert!(formula.contains(req), "Homebrew formula missing '{req}'");
    }

    let scoop = fs::read_to_string("contrib/packaging/scoop/frameassembly.json")
        .expect("Missing Scoop manifest");
    for req in [
        &format!("\"version\": \"{ver}\""),
        "\"license\": \"MIT\"",
        "\"bin\": \"frameassembly.exe\"",
        "\"64bit\":",
        "\"arm64\":",
    ] {
        assert!(scoop.contains(req), "Scoop manifest missing '{req}'");
    }

    // 4. `update-checksums.sh` syntax, `--help`, and dry `--sums-file` execution in TempDir
    let script_path = Path::new("contrib/packaging/update-checksums.sh");
    verify_bash_syntax(script_path);
    if cfg!(unix) {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            fs::metadata(script_path).unwrap().permissions().mode() & 0o111 != 0,
            "update-checksums.sh must be executable"
        );
        let help_out = Command::new("bash")
            .arg(script_path)
            .arg("--help")
            .output()
            .expect("run update-checksums.sh --help");
        assert!(help_out.status.success());
        assert!(String::from_utf8_lossy(&help_out.stdout).contains("--sums-file"));

        let temp = TempDir::new("checksums_dry");
        let temp_pkg = temp.join("contrib/packaging");
        copy_dir_all(Path::new("contrib/packaging"), &temp_pkg);

        let (h1, h2, h3, h4, h5, h6) = (
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64),
            "4".repeat(64),
            "5".repeat(64),
            "6".repeat(64),
        );
        let sums = temp.join("SHA256SUMS.txt");
        fs::write(
            &sums,
            format!(
                "{h1}  frameassembly-linux-x64.tar.gz\n\
                 {h2}  frameassembly-linux-arm64.tar.gz\n\
                 {h3}  frameassembly-macos-x64.tar.gz\n\
                 {h4}  frameassembly-macos-arm64.tar.gz\n\
                 {h5}  frameassembly-windows-x64.zip\n\
                 {h6}  frameassembly-windows-arm64.zip\n"
            ),
        )
        .unwrap();

        let run_out = Command::new("bash")
            .arg(script_path)
            .arg("--sums-file")
            .arg(&sums)
            .arg("--repo-root")
            .arg(temp.path())
            .arg(ver)
            .output()
            .expect("run update-checksums.sh --sums-file");
        assert!(
            run_out.status.success(),
            "update-checksums.sh failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        let updated_rb = fs::read_to_string(temp_pkg.join("homebrew/Formula/frameassembly.rb")).unwrap();
        assert!(
            updated_rb.contains(&h1)
                && updated_rb.contains(&h2)
                && updated_rb.contains(&h3)
                && updated_rb.contains(&h4)
        );
        let updated_scoop = fs::read_to_string(temp_pkg.join("scoop/frameassembly.json")).unwrap();
        assert!(updated_scoop.contains(&h5) && updated_scoop.contains(&h6));
    }
}

/// Verifies CI workflow guards in `.github/workflows/rust.yml` and `.github/workflows/release.yml`
/// (locked builds/checks, `checkout_ref` pinning, secret gating, strip symbols, and zero main commits).
#[test]
fn test_ci_workflow_guards_rust_and_release() {
    let rust_yml = fs::read_to_string(".github/workflows/rust.yml")
        .expect("Missing .github/workflows/rust.yml")
        .replace("\r\n", "\n");
    for req in [
        "cargo build --locked",
        "cargo test --locked",
        "cargo clippy --locked",
        "cargo doc --locked",
        "frameassembly-wasm/Cargo.toml",
    ] {
        assert!(rust_yml.contains(req), "rust.yml missing '{req}'");
    }

    let release_yml = fs::read_to_string(".github/workflows/release.yml")
        .expect("Missing .github/workflows/release.yml")
        .replace("\r\n", "\n");
    for req in [
        "paths:\n      - 'Cargo.toml'",
        "workflow_dispatch:",
        "wasm:",
        "vscode-extension:",
        "publish:",
        "homebrew-tap-FrameAssembly",
        "wasm-pack build --release --target web",
        "frameassembly_${ARCH}.deb",
        "update-checksums.sh",
    ] {
        assert!(release_yml.contains(req), "release.yml missing '{req}'");
    }

    for sec in ["NPM_TOKEN", "CARGO_REGISTRY_TOKEN", "VSCE_PAT", "HOMEBREW_TAP_TOKEN"] {
        assert!(
            release_yml.contains(&format!("secrets.{sec}"))
                && release_yml.contains(&format!("if: ${{{{ env.{sec} != '' }}}}")),
            "release.yml must gate '{sec}' properly"
        );
    }

    for banned in [
        "CARGO_PROFILE_RELEASE_STRIP: none",
        "Auto-sync manifest checksums onto main",
        "auto-sync release",
        "git checkout -B main origin/main",
        "git pull --rebase origin main",
        "git add contrib/packaging/",
        concat!("OVSX_", "PAT"),
        concat!("AU", "R_SSH_PRIVATE_KEY"),
        concat!("WIN", "GET_TOKEN"),
        concat!("npx ", "ovsx"),
        concat!("au", "r.archlinux.org"),
        concat!("win", "get-pkgs"),
    ] {
        assert!(
            !release_yml.contains(banned),
            "release.yml must not contain forbidden string '{banned}'"
        );
    }

    let (before_publish, after_publish) = release_yml
        .split_once("\n  publish:\n")
        .expect("release.yml must define publish job");
    assert!(before_publish.contains("cargo metadata --locked"));
    assert!(before_publish.contains("needs.prepare.outputs.checkout_ref"));
    assert!(before_publish.contains("wasm-pack build --release --target web -- --locked"));
    assert!(!before_publish.contains("FrameAssembly 3.4 Quickstart"));
    assert!(!before_publish.contains("ref: ${{ needs.prepare.outputs.tag }}"));
    assert!(!before_publish.contains("git push origin \"$TAG\""));
    assert!(!before_publish.contains("npm publish"));
    assert!(!before_publish.contains("@vscode/vsce@latest publish"));
    assert!(!before_publish.contains("cargo publish"));

    assert!(after_publish.contains("git push origin \"$TAG\""));
    assert!(after_publish.contains("npm publish"));
    assert!(after_publish.contains("@vscode/vsce@latest publish"));
    assert!(after_publish.contains("cargo publish --locked"));
    assert!(after_publish.contains("path: ${{ runner.temp }}/wasm-dist"));
    assert!(after_publish.contains("RUNNER_TEMP"));
    assert!(after_publish.contains("Verify downstream registry publishes"));
    assert!(!after_publish.contains("--token"));
    assert!(!after_publish.contains("registry-url"));
    assert!(!after_publish.contains("path: wasm-dist\n"));

    let (_, npm_oidc_and_after) = after_publish
        .split_once("Publish to NPM Registry via OIDC Trusted Publisher")
        .expect("release.yml must define NPM OIDC publish step");
    let (npm_oidc_step, _) = npm_oidc_and_after
        .split_once("Publish to Visual Studio Marketplace")
        .expect("release.yml must define VS Code Marketplace publish step after NPM OIDC");
    let cleanup_idx = npm_oidc_step
        .find("NPM_CONFIG_USERCONFIG")
        .expect("NPM OIDC step must clean up NPM_CONFIG_USERCONFIG");
    let npm_install_idx = npm_oidc_step
        .find("npm install -g npm@latest")
        .expect("NPM OIDC step must install npm@latest");
    assert!(
        cleanup_idx < npm_install_idx,
        "NPM_CONFIG_USERCONFIG cleanup must appear before npm install -g npm@latest in NPM OIDC step"
    );
}

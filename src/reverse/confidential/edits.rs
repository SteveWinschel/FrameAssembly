//! Lexer-driven span collection and non-overlapping text replacement for `.frasm` redaction.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;
use std::collections::HashMap;

use crate::ast::Protocol;
use crate::ast::registry::protocol_by_keyword;
use crate::error::CompilerError;
use crate::lexer::{SpannedSliceToken, Token, lex_with_slices};
use crate::reverse::{escape_frasm_string, format_mac_lower};

use super::crypto::{
    CryptoEngine, is_even_hex, is_preserved_ip, is_preserved_mac, make_snmc_ipv6, make_snmc_mac,
    parse_mac_bytes, snmc_ipv6_low24, snmc_mac_low24, try_anonymize_ams_netid, try_anonymize_cidr,
    try_anonymize_ip_or_hostport,
};
use super::rules::{
    CredentialMode, credential_replacement_mode, generic_identity_modifier, is_cut_body_keyword,
    is_domain_modifier, is_sensitive_header_name, l2_discovery_limit,
};
use super::{ConfidentialCategory, ConfidentialInventory, ConfidentialOptions, TextEdit};

/// Returns `true` when `token` carries a textual or literal modifier value (not punctuation/keyword).
fn is_value_token(token: Token<'_>) -> bool {
    matches!(
        token,
        Token::StringLit(_)
            | Token::Ident(_)
            | Token::IpAddress(_)
            | Token::MacAddress(_)
            | Token::OidStr(_)
    )
}

/// Returns `true` when `token` is a quoted string literal or bare identifier.
fn is_string_or_ident(token: Token<'_>) -> bool {
    matches!(token, Token::StringLit(_) | Token::Ident(_))
}

/// Decodes a token's logical string value, unescaping double-quoted string literals.
fn decode_token_text(token: Token<'_>, slice: &str) -> Option<String> {
    match token {
        Token::StringLit(_) => {
            let inner = slice.strip_prefix('"')?.strip_suffix('"')?;
            crate::parser::unescape_string(inner)
                .ok()
                .or_else(|| Some(inner.to_string()))
        }
        Token::Ident(_) | Token::IpAddress(_) | Token::MacAddress(_) | Token::OidStr(_) => {
            Some(slice.to_string())
        }
        _ => None,
    }
}

/// Formats `value` to match the lexical shape of `original_token` without breaking `.frasm` syntax.
fn format_replacement_token(original_token: Token<'_>, value: &str) -> String {
    if matches!(original_token, Token::StringLit(_)) {
        return format!("\"{}\"", escape_frasm_string(value));
    }
    if matches!(
        original_token,
        Token::IpAddress(_) | Token::MacAddress(_) | Token::Number(_)
    ) {
        return value.to_string();
    }
    let is_safe_ident = !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value.bytes().all(|byte_val| {
            byte_val.is_ascii_alphanumeric() || byte_val == b'_' || byte_val == b'-'
        });
    if is_safe_ident && protocol_by_keyword(value).is_none() {
        value.to_string()
    } else {
        format!("\"{}\"", escape_frasm_string(value))
    }
}

/// Transforms a DNS-family `rdata` value, routing IPs to Category 1 and domain/MX values to Category 3.
fn transform_dns_rdata(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> Option<(ConfidentialCategory, Option<String>)> {
    if let Some(ip_result) = try_anonymize_ip_or_hostport(text, engine) {
        return ip_result.map(|mapped| {
            (
                ConfidentialCategory::Ip,
                options.obfuscate_ips.then_some(mapped),
            )
        });
    }
    let mut split_iter = text.split_whitespace();
    if let (Some(pref), Some(target), None) =
        (split_iter.next(), split_iter.next(), split_iter.next())
        && pref.parse::<u16>().is_ok()
    {
        let mapped = engine.map(|crypto| format!("{pref} {}", crypto.pseudonymize_domain(target)));
        return Some((
            ConfidentialCategory::NamesAndIds,
            options.obfuscate_names_and_ids.then_some(mapped).flatten(),
        ));
    }
    let mapped = engine.map(|crypto| {
        if text.contains('.') && !text.contains(' ') {
            crypto.pseudonymize_domain(text)
        } else {
            crypto.pseudonymize_identifier(b"frasm-rdata-v1", "val", text)
        }
    });
    Some((
        ConfidentialCategory::NamesAndIds,
        options.obfuscate_names_and_ids.then_some(mapped).flatten(),
    ))
}

/// Redacts query parameter values in `query` while preserving parameter keys and `&` separators.
fn redact_query_string(query: &str) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((param_name, _)) = pair.split_once('=') {
            parts.push(format!("{param_name}=REDACTED"));
        } else if !pair.is_empty() {
            parts.push(String::from("REDACTED"));
        }
    }
    parts.join("&")
}

/// Transforms a path, query, and optional fragment while preserving leading `/` structure.
fn pseudonymize_path_and_query(
    path_and_query: &str,
    engine: Option<&CryptoEngine>,
) -> (bool, String) {
    let (before_frag, fragment_opt) = match path_and_query.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (path_and_query, None),
    };
    let (path_part, query_opt) = match before_frag.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_frag, None),
    };

    let has_non_empty_segment = path_part.split('/').any(|segment| !segment.is_empty());
    let has_query = query_opt.is_some_and(|query| !query.is_empty());
    let has_frag = fragment_opt.is_some_and(|frag| !frag.is_empty());
    if !has_non_empty_segment && !has_query && !has_frag {
        return (false, path_and_query.to_string());
    }
    let Some(crypto) = engine else {
        return (true, String::new());
    };

    let mut rebuilt = String::with_capacity(path_and_query.len() + 16);
    if has_non_empty_segment {
        let segments: Vec<&str> = path_part.split('/').collect();
        for (index, segment) in segments.iter().enumerate() {
            if index > 0 {
                rebuilt.push('/');
            }
            if !segment.is_empty() {
                rebuilt.push_str(&crypto.pseudonymize_path_segment(segment));
            }
        }
    } else {
        rebuilt.push_str(path_part);
    }

    if let Some(query) = query_opt {
        rebuilt.push('?');
        rebuilt.push_str(&redact_query_string(query));
    }
    if fragment_opt.is_some() {
        rebuilt.push_str("#redacted");
    }
    (true, rebuilt)
}

/// Transforms a URL host authority (`host`, `host:port`, `[ipv6]:port`, optionally `user@host`).
fn transform_url_authority(
    authority: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let (userinfo_opt, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, rest)) => (Some(userinfo), rest),
        None => (None, authority),
    };

    let mut touched_ip = false;
    let mut touched_name = userinfo_opt.is_some();

    let new_hostport = if let Some(ip_match) = try_anonymize_ip_or_hostport(hostport, engine) {
        match ip_match {
            Some(mapped) => {
                touched_ip = true;
                if options.obfuscate_ips {
                    mapped
                } else {
                    hostport.to_string()
                }
            }
            None => hostport.to_string(),
        }
    } else if !hostport.is_empty() {
        touched_name = true;
        if options.obfuscate_names_and_ids {
            match engine {
                Some(crypto) => {
                    if let Some((host, port)) = hostport.rsplit_once(':')
                        && !port.is_empty()
                        && port.bytes().all(|ch| ch.is_ascii_digit())
                        && !host.contains(':')
                    {
                        format!("{}:{port}", crypto.pseudonymize_domain(host))
                    } else {
                        crypto.pseudonymize_domain(hostport)
                    }
                }
                None => String::new(),
            }
        } else {
            hostport.to_string()
        }
    } else {
        String::new()
    };

    let rebuilt = if let Some(userinfo) = userinfo_opt {
        let new_user = if options.obfuscate_names_and_ids {
            "redacted"
        } else {
            userinfo
        };
        format!("{new_user}@{new_hostport}")
    } else {
        new_hostport
    };

    (touched_ip, touched_name, rebuilt)
}

/// Transforms a `sip:`/`sips:` URI (optionally inside `<...>` with trailing `;params`).
fn transform_sip_value(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let trimmed = text.trim();
    if let Some((leading, rest)) = trimmed.split_once('<')
        && let Some((inside_uri, trailing)) = rest.split_once('>')
    {
        let (ip_hit, name_hit, new_uri) = transform_sip_uri_core(inside_uri, options, engine);
        let new_leading = if !leading.trim().is_empty() {
            if options.obfuscate_names_and_ids {
                "\"redacted\" "
            } else {
                leading
            }
        } else {
            leading
        };
        let extra_name = !leading.trim().is_empty();
        let rebuilt = format!("{new_leading}<{new_uri}>{trailing}");
        return (ip_hit, name_hit || extra_name, rebuilt);
    }

    if trimmed.to_ascii_lowercase().starts_with("sip:")
        || trimmed.to_ascii_lowercase().starts_with("sips:")
    {
        return transform_sip_uri_core(trimmed, options, engine);
    }

    // `via` headers (e.g., `SIP/2.0/UDP 10.1.2.3:5060;branch=...`) or bare `callid` strings.
    let mut touched_ip = false;
    let mut touched_name = false;
    let mut output_parts = Vec::new();
    for part in trimmed.split_whitespace() {
        let (main_part, param_suffix) = match part.split_once(';') {
            Some((main, params)) => (main, Some(params)),
            None => (part, None),
        };
        if let Some(ip_match) = try_anonymize_ip_or_hostport(main_part, engine) {
            let replaced = match ip_match {
                Some(mapped) => {
                    touched_ip = true;
                    if options.obfuscate_ips {
                        mapped
                    } else {
                        main_part.to_string()
                    }
                }
                None => main_part.to_string(),
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        } else if main_part.starts_with("SIP/") {
            output_parts.push(part.to_string());
        } else if let Some((left, right)) = main_part.split_once('@') {
            touched_name = true;
            let new_left = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-id-v1", "id", left))
                    .unwrap_or_default()
            } else {
                left.to_string()
            };
            let new_right = if let Some(ip_match) = try_anonymize_ip_or_hostport(right, engine) {
                match ip_match {
                    Some(mapped) => {
                        touched_ip = true;
                        if options.obfuscate_ips {
                            mapped
                        } else {
                            right.to_string()
                        }
                    }
                    None => right.to_string(),
                }
            } else if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_domain(right))
                    .unwrap_or_default()
            } else {
                right.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{new_left}@{new_right};{params}")),
                None => output_parts.push(format!("{new_left}@{new_right}")),
            }
        } else if main_part.contains('.') {
            touched_name = true;
            let replaced = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_domain(main_part))
                    .unwrap_or_default()
            } else {
                main_part.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        } else {
            touched_name = true;
            let replaced = if options.obfuscate_names_and_ids {
                engine
                    .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-v1", "sip", main_part))
                    .unwrap_or_default()
            } else {
                main_part.to_string()
            };
            match param_suffix {
                Some(params) => output_parts.push(format!("{replaced};{params}")),
                None => output_parts.push(replaced),
            }
        }
    }

    (touched_ip, touched_name, output_parts.join(" "))
}

/// Transforms the core `sip:user@host:port;params` portion of a SIP URI.
fn transform_sip_uri_core(
    uri: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let Some((scheme, after_scheme)) = uri.split_once(':') else {
        return (false, false, uri.to_string());
    };
    let (main_part, params_opt) = match after_scheme.split_once(';') {
        Some((main, params)) => (main, Some(params)),
        None => (after_scheme, None),
    };
    let (user_opt, hostport) = match main_part.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, main_part),
    };

    let mut touched_ip = false;
    let mut touched_name = user_opt.is_some();

    let new_user = user_opt.map(|user| {
        if options.obfuscate_names_and_ids {
            engine
                .map(|crypto| crypto.pseudonymize_identifier(b"frasm-sip-usr-v1", "usr", user))
                .unwrap_or_default()
        } else {
            user.to_string()
        }
    });

    let new_hostport = if let Some(ip_match) = try_anonymize_ip_or_hostport(hostport, engine) {
        match ip_match {
            Some(mapped) => {
                touched_ip = true;
                if options.obfuscate_ips {
                    mapped
                } else {
                    hostport.to_string()
                }
            }
            None => hostport.to_string(),
        }
    } else if !hostport.is_empty() {
        touched_name = true;
        if options.obfuscate_names_and_ids {
            match engine {
                Some(crypto) => {
                    if let Some((host, port)) = hostport.rsplit_once(':')
                        && !port.is_empty()
                        && port.bytes().all(|ch| ch.is_ascii_digit())
                        && !host.contains(':')
                    {
                        format!("{}:{port}", crypto.pseudonymize_domain(host))
                    } else {
                        crypto.pseudonymize_domain(hostport)
                    }
                }
                None => String::new(),
            }
        } else {
            hostport.to_string()
        }
    } else {
        String::new()
    };

    let mut rebuilt = String::with_capacity(uri.len() + 16);
    rebuilt.push_str(scheme);
    rebuilt.push(':');
    if let Some(user) = new_user {
        rebuilt.push_str(&user);
        rebuilt.push('@');
    }
    rebuilt.push_str(&new_hostport);
    if let Some(params) = params_opt {
        rebuilt.push(';');
        rebuilt.push_str(params);
    }
    (touched_ip, touched_name, rebuilt)
}

/// Transforms a URL (`scheme://authority/path?query`) or origin-form URI (`/path?query`).
fn transform_uri_or_url(
    text: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
) -> (bool, bool, String) {
    let lowered = text.to_ascii_lowercase();
    if lowered.starts_with("sip:") || lowered.starts_with("sips:") {
        return transform_sip_uri_core(text, options, engine);
    }
    if let Some((scheme, after_scheme)) = text.split_once("://") {
        let (authority, path_and_query) = match after_scheme.find('/') {
            Some(slash_index) => (&after_scheme[..slash_index], &after_scheme[slash_index..]),
            None => (after_scheme, ""),
        };
        let (ip_hit, name_hit, new_authority) = transform_url_authority(authority, options, engine);
        let (path_hit, new_path) = if path_and_query.is_empty() {
            (false, String::new())
        } else if options.obfuscate_names_and_ids {
            pseudonymize_path_and_query(path_and_query, engine)
        } else {
            (
                pseudonymize_path_and_query(path_and_query, None).0,
                path_and_query.to_string(),
            )
        };
        let rebuilt = format!("{scheme}://{new_authority}{new_path}");
        return (ip_hit, name_hit || path_hit, rebuilt);
    }

    if text.starts_with('/') {
        let (path_hit, new_path) = if options.obfuscate_names_and_ids {
            pseudonymize_path_and_query(text, engine)
        } else {
            (pseudonymize_path_and_query(text, None).0, text.to_string())
        };
        return (false, path_hit, new_path);
    }

    let (path_hit, new_value) = if options.obfuscate_names_and_ids {
        pseudonymize_path_and_query(text, engine)
    } else {
        (pseudonymize_path_and_query(text, None).0, text.to_string())
    };
    (false, path_hit, new_value)
}

/// Computes the removal byte range for a Category 5 clause, collapsing adjacent horizontal whitespace.
fn compute_cut_span(source: &str, clause_start: usize, clause_end: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut line_start = clause_start;
    while line_start > 0 && bytes[line_start - 1] != b'\n' && bytes[line_start - 1] != b'\r' {
        line_start -= 1;
    }
    let prefix_before_clause = &bytes[line_start..clause_start];
    let has_content_before = prefix_before_clause
        .iter()
        .any(|byte_val| !matches!(byte_val, b' ' | b'\t'));

    if has_content_before {
        let mut adjusted_start = clause_start;
        while adjusted_start > line_start && matches!(bytes[adjusted_start - 1], b' ' | b'\t') {
            adjusted_start -= 1;
        }
        (adjusted_start, clause_end)
    } else {
        let mut adjusted_end = clause_end;
        while adjusted_end < bytes.len() && matches!(bytes[adjusted_end], b' ' | b'\t') {
            adjusted_end += 1;
        }
        (clause_start, adjusted_end)
    }
}

/// Tracks block-level lexical scope while scanning a `.frasm` program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockKind {
    /// Outside any top-level block.
    TopLevel,
    /// Inside `host <ident> { ... }`.
    Host,
    /// Inside `flow <ident>(...) { ... }` or `compile { ... }` (including nested `repeat`/`iterate`/`sweep` blocks).
    Statements,
}

/// Records an edit for a single token value when `category` is enabled in `options`.
fn push_value_edit(
    edits: &mut Vec<TextEdit>,
    inventory: &mut ConfidentialInventory,
    options: &ConfidentialOptions,
    category: ConfidentialCategory,
    token: Token<'_>,
    span: &core::ops::Range<usize>,
    replacement_value: Option<String>,
) {
    inventory.record(category);
    if options.is_enabled(category)
        && let Some(new_text) = replacement_value
    {
        edits.push(TextEdit {
            start: span.start,
            end: span.end,
            replacement: format_replacement_token(token, &new_text),
        });
    }
}

/// Records a Category 5 cut edit for `clause_start..clause_end`.
fn push_cut_edit(
    source: &str,
    edits: &mut Vec<TextEdit>,
    inventory: &mut ConfidentialInventory,
    options: &ConfidentialOptions,
    clause_start: usize,
    clause_end: usize,
) {
    inventory.record(ConfidentialCategory::PayloadsAndBodies);
    if options.cut_payloads_and_bodies {
        let (cut_start, cut_end) = compute_cut_span(source, clause_start, clause_end);
        edits.push(TextEdit {
            start: cut_start,
            end: cut_end,
            replacement: String::new(),
        });
    }
}

/// Records any non-preserved IPv6 address's low 24 bits into `snmc_low24_set` (during inventory
/// scans) or `snmc_map` (during replacement passes) so Solicited-Node Multicast redaction stays synced.
fn record_ipv6_target(
    address: IpAddr,
    engine: Option<&CryptoEngine>,
    snmc_map: &mut HashMap<[u8; 3], [u8; 3]>,
) {
    if let IpAddr::V6(v6) = address
        && !is_preserved_ip(address)
    {
        let orig = v6.octets();
        let orig_low24 = [orig[13], orig[14], orig[15]];
        let mapped_low24 = match engine {
            Some(crypto) => {
                let anon = crypto.anonymize_ipv6(v6).octets();
                [anon[13], anon[14], anon[15]]
            }
            None => orig_low24,
        };
        snmc_map.insert(orig_low24, mapped_low24);
    }
}

/// Scans `tokens` from `source` to tally the inventory and collect non-overlapping [`TextEdit`] items.
pub(super) fn collect_confidential_edits(
    frasm_source: &str,
    options: &ConfidentialOptions,
    compute_replacements: bool,
) -> Result<(ConfidentialInventory, Vec<TextEdit>), CompilerError> {
    let engine = compute_replacements.then(|| CryptoEngine::new(options.key));
    let mut snmc_map: HashMap<[u8; 3], [u8; 3]> = HashMap::new();
    let mut inventory = ConfidentialInventory::default();
    let mut edits = Vec::new();
    collect_confidential_edits_in_block(
        frasm_source,
        BlockKind::TopLevel,
        options,
        engine.as_ref(),
        &mut snmc_map,
        &mut inventory,
        &mut edits,
        compute_replacements,
    )?;
    Ok((inventory, edits))
}

/// Scans and optionally collects redaction edits inside a single known lexical block scope
/// (used by streaming `reverse -c` to avoid buffering or re-parsing whole files).
#[expect(
    clippy::too_many_arguments,
    reason = "streaming line scanner shares engine, SNMC map, inventory, and edit buffers without wrapper allocations"
)]
pub(super) fn collect_confidential_edits_in_block(
    frasm_source: &str,
    initial_block: BlockKind,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
    snmc_map: &mut HashMap<[u8; 3], [u8; 3]>,
    inventory: &mut ConfidentialInventory,
    edits: &mut Vec<TextEdit>,
    compute_replacements: bool,
) -> Result<(), CompilerError> {
    let tokens: Vec<SpannedSliceToken<'_>> = lex_with_slices(frasm_source)?;

    // Pre-pass non-preserved IPv6 literals in `host` blocks and `target <ipv6>` clauses so
    // Solicited-Node Multicast (`ff02::1:ffXX:XXXX` and `33:33:ff:XX:XX:XX`) rewrites consistently
    // even when a multicast address precedes its matching `target <ipv6>` on the same line.
    if options.obfuscate_ips {
        for (tok_idx, (tok, _, slice)) in tokens.iter().enumerate() {
            if matches!(tok, Token::IpAddress(_))
                && let Ok(addr) = slice.parse::<IpAddr>()
                && !is_preserved_ip(addr)
            {
                let is_target_or_host = initial_block == BlockKind::Host
                    || tok_idx > 0 && tokens[tok_idx - 1].0 == Token::Kw("target")
                    || (initial_block == BlockKind::TopLevel
                        && tok_idx > 0
                        && matches!(
                            tokens[tok_idx - 1].0,
                            Token::Ip | Token::Kw("ipv6") | Token::Kw("target")
                        ));
                if is_target_or_host {
                    record_ipv6_target(addr, engine, snmc_map);
                }
            }
        }
    }

    let mut block_kind = initial_block;
    let mut pending_block = BlockKind::TopLevel;
    let mut brace_depth = usize::from(initial_block != BlockKind::TopLevel);
    let mut active_protocol: Option<Protocol> = None;
    let mut expecting_callee = false;
    let mut expecting_protocol = false;

    let mut index = 0usize;
    while index < tokens.len() {
        let (token, ref span, slice) = tokens[index];

        match token {
            Token::Host if block_kind == BlockKind::TopLevel => {
                pending_block = BlockKind::Host;
                index += 1;
                continue;
            }
            Token::Flow | Token::Compile if block_kind == BlockKind::TopLevel => {
                pending_block = BlockKind::Statements;
                index += 1;
                continue;
            }
            Token::LBrace => {
                brace_depth += 1;
                if brace_depth == 1 {
                    block_kind = pending_block;
                    pending_block = BlockKind::TopLevel;
                }
                active_protocol = None;
                expecting_callee = false;
                expecting_protocol = false;
                index += 1;
                continue;
            }
            Token::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 {
                    block_kind = BlockKind::TopLevel;
                }
                active_protocol = None;
                expecting_callee = false;
                expecting_protocol = false;
                index += 1;
                continue;
            }
            _ => {}
        }

        if block_kind == BlockKind::Host {
            handle_host_block_token(
                token, span, slice, options, engine, snmc_map, inventory, edits,
            );
            index += 1;
            continue;
        }

        if block_kind != BlockKind::Statements {
            index += 1;
            continue;
        }

        if matches!(token, Token::LeftArrow | Token::RightArrow) {
            active_protocol = None;
            expecting_callee = true;
            expecting_protocol = false;
            index += 1;
            continue;
        }

        if expecting_callee {
            expecting_callee = false;
            expecting_protocol = true;
            index += 1;
            continue;
        }

        if expecting_protocol {
            expecting_protocol = false;
            if !is_value_token(token)
                && let Some(meta) = protocol_by_keyword(slice)
            {
                active_protocol = Some(meta.protocol);
                index += 1;
                continue;
            }
        }

        // Category 5 universal clauses: `comment`, `payload`, `hexpayload`.
        if matches!(token, Token::Comment | Token::Payload | Token::HexPayload)
            && let Some((val_tok, val_span, _)) = tokens.get(index + 1)
            && is_value_token(*val_tok)
        {
            push_cut_edit(
                frasm_source,
                edits,
                inventory,
                options,
                span.start,
                val_span.end,
            );
            index += 2;
            continue;
        }

        // Category 4 universal TCP hex options: `tcpao`, `mptcp`, `tfo`, `tcpmd5`.
        if matches!(
            token,
            Token::Kw("tcpao") | Token::Kw("mptcp") | Token::Kw("tfo") | Token::Kw("tcpmd5")
        ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
            && is_string_or_ident(*val_tok)
        {
            let replacement = if compute_replacements {
                decode_token_text(*val_tok, val_slice).map(|raw| {
                    let normalized = if is_even_hex(&raw) {
                        raw.to_ascii_lowercase()
                    } else {
                        raw
                    };
                    let byte_len = if is_even_hex(&normalized) {
                        (normalized.len() / 2).max(1)
                    } else {
                        16
                    };
                    engine
                        .map(|crypto| {
                            crypto.hmac_hex(b"frasm-tcp-opt-v1", normalized.as_bytes(), byte_len)
                        })
                        .unwrap_or_default()
                })
            } else {
                None
            };
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
            index += 2;
            continue;
        }

        // Skip `dhcp subnetmask <ip>` and SNMP/AgentX OIDs shaped like IPv4 literals.
        if (matches!(
            token,
            Token::Kw("subnetmask") | Token::Kw("enterprise") | Token::Kw("oidval")
        ) || (token == Token::Kw("oid")
            && matches!(
                active_protocol,
                None | Some(Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3 | Protocol::Agentx)
            )))
            && let Some((next_tok, _, _)) = tokens.get(index + 1)
            && matches!(
                next_tok,
                Token::IpAddress(_) | Token::OidStr(_) | Token::StringLit(_)
            )
        {
            index += 2;
            continue;
        }

        // Protocol-scoped handling.
        if let Some(protocol) = active_protocol
            && !is_value_token(token)
            && let Some(consumed) = handle_protocol_modifier(
                frasm_source,
                protocol,
                &tokens,
                index,
                options,
                engine,
                inventory,
                edits,
            )
        {
            index += consumed;
            continue;
        }

        // Standalone IP literals (including `-c` Solicited-Node Multicast `ff02::1:ffXX:XXXX` rewrite).
        if matches!(token, Token::IpAddress(_)) {
            if let Ok(address) = slice.parse::<IpAddr>() {
                if !is_preserved_ip(address) {
                    record_ipv6_target(address, engine, snmc_map);
                    let replacement = engine.map(|crypto| crypto.anonymize_ip(address).to_string());
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                } else if let IpAddr::V6(v6) = address
                    && let Some(low24) = snmc_ipv6_low24(v6)
                    && let Some(&mapped_low24) = snmc_map.get(&low24)
                {
                    let replacement = engine.map(|_| make_snmc_ipv6(mapped_low24).to_string());
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                }
            }
            index += 1;
            continue;
        }

        // Standalone MAC literals (including `-c` Solicited-Node Multicast `33:33:ff:XX:XX:XX` rewrite).
        if matches!(token, Token::MacAddress(_)) {
            if let Some(mac) = parse_mac_bytes(slice) {
                if !is_preserved_mac(mac) {
                    let replacement =
                        engine.map(|crypto| format_mac_lower(crypto.anonymize_unicast_mac(mac)));
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::MacAndL2,
                        token,
                        span,
                        replacement,
                    );
                } else if let Some(low24) = snmc_mac_low24(mac)
                    && let Some(&mapped_low24) = snmc_map.get(&low24)
                {
                    let replacement = engine.map(|_| format_mac_lower(make_snmc_mac(mapped_low24)));
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                }
            }
            index += 1;
            continue;
        }

        index += 1;
    }

    Ok(())
}

/// Handles IP and MAC literals inside a `host <ident> { ... }` declaration block.
#[expect(
    clippy::too_many_arguments,
    reason = "host block token handler updates SNMC map, inventory, and edits in place"
)]
fn handle_host_block_token(
    token: Token<'_>,
    span: &core::ops::Range<usize>,
    slice: &str,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
    snmc_map: &mut HashMap<[u8; 3], [u8; 3]>,
    inventory: &mut ConfidentialInventory,
    edits: &mut Vec<TextEdit>,
) {
    match token {
        Token::IpAddress(_) => {
            if let Ok(address) = slice.parse::<IpAddr>() {
                if !is_preserved_ip(address) {
                    record_ipv6_target(address, engine, snmc_map);
                    let replacement = engine.map(|crypto| crypto.anonymize_ip(address).to_string());
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                } else if let IpAddr::V6(v6) = address
                    && let Some(low24) = snmc_ipv6_low24(v6)
                    && let Some(&mapped_low24) = snmc_map.get(&low24)
                {
                    let replacement = engine.map(|_| make_snmc_ipv6(mapped_low24).to_string());
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                }
            }
        }
        Token::MacAddress(_) => {
            if let Some(mac) = parse_mac_bytes(slice) {
                if !is_preserved_mac(mac) {
                    let replacement =
                        engine.map(|crypto| format_mac_lower(crypto.anonymize_unicast_mac(mac)));
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::MacAndL2,
                        token,
                        span,
                        replacement,
                    );
                } else if let Some(low24) = snmc_mac_low24(mac)
                    && let Some(&mapped_low24) = snmc_map.get(&low24)
                {
                    let replacement = engine.map(|_| format_mac_lower(make_snmc_mac(mapped_low24)));
                    push_value_edit(
                        edits,
                        inventory,
                        options,
                        ConfidentialCategory::Ip,
                        token,
                        span,
                        replacement,
                    );
                }
            }
        }
        _ => {}
    }
}

/// Handles a single protocol-scoped modifier at `tokens[index]`, returning how many tokens were consumed.
#[expect(
    clippy::too_many_arguments,
    reason = "protocol modifier handler takes immutable scan context and output buffers"
)]
fn handle_protocol_modifier(
    frasm_source: &str,
    protocol: Protocol,
    tokens: &[SpannedSliceToken<'_>],
    index: usize,
    options: &ConfidentialOptions,
    engine: Option<&CryptoEngine>,
    inventory: &mut ConfidentialInventory,
    edits: &mut Vec<TextEdit>,
) -> Option<usize> {
    let (_, ref kw_span, keyword) = tokens[index];

    // SNMPv1..v3 `varbind <oid> string "<value>"` (Category 5); skip `<oid>` for other varbind types.
    if matches!(
        protocol,
        Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3
    ) && keyword == "varbind"
        && let Some((oid_tok, _, _)) = tokens.get(index + 1)
        && matches!(
            oid_tok,
            Token::OidStr(_) | Token::IpAddress(_) | Token::StringLit(_)
        )
    {
        if let Some((Token::Kw("string"), _, _)) = tokens.get(index + 2)
            && let Some((val_tok, val_span, _)) = tokens.get(index + 3)
            && matches!(val_tok, Token::StringLit(_))
        {
            push_cut_edit(
                frasm_source,
                edits,
                inventory,
                options,
                kw_span.start,
                val_span.end,
            );
            return Some(4);
        }
        return Some(2);
    }

    // SNMPv3 `auth <alg> "<password>"` and `priv <alg> "<password>"` (preserve `<alg>`).
    if protocol == Protocol::Snmp3
        && matches!(keyword, "auth" | "priv")
        && let Some((alg_tok, _, _)) = tokens.get(index + 1)
        && !is_value_token(*alg_tok)
        && let Some((pw_tok, pw_span, _)) = tokens.get(index + 2)
        && matches!(pw_tok, Token::StringLit(_))
    {
        let replacement = engine.map(|_| String::from("REDACTED1234"));
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::Credentials,
            *pw_tok,
            pw_span,
            replacement,
        );
        return Some(3);
    }

    // HTTP and SIP `header "<name>" "<value>"` (redact sensitive credential/cookie/token/key/session headers).
    if matches!(protocol, Protocol::Http | Protocol::Sip)
        && keyword == "header"
        && let Some((name_tok, _, name_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*name_tok)
        && let Some((val_tok, val_span, _)) = tokens.get(index + 2)
        && is_string_or_ident(*val_tok)
    {
        if let Some(header_name) = decode_token_text(*name_tok, name_slice)
            && is_sensitive_header_name(&header_name)
        {
            let replacement = engine.map(|_| String::from("REDACTED"));
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
        }
        return Some(3);
    }

    // Category 5 protocol-scoped free-text modifiers.
    if is_cut_body_keyword(protocol, keyword)
        && let Some((val_tok, val_span, _)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        push_cut_edit(
            frasm_source,
            edits,
            inventory,
            options,
            kw_span.start,
            val_span.end,
        );
        return Some(2);
    }

    // Category 2 L2 discovery string modifiers.
    if let Some(max_bytes) = l2_discovery_limit(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice)
                .map(|raw| crypto.pseudonymize_l2_value(&raw, max_bytes))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::MacAndL2,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 4 protocol-scoped credentials & hex-validated secret fields.
    if let Some(mode) = credential_replacement_mode(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
    {
        let matches_shape = match mode {
            CredentialMode::QuotedOnlyLiteral(_) => matches!(val_tok, Token::StringLit(_)),
            CredentialMode::HmacU16 | CredentialMode::HmacU32 => {
                matches!(val_tok, Token::Number(_))
            }
            _ => is_string_or_ident(*val_tok),
        };
        if matches_shape {
            let replacement = match (engine, mode) {
                (None, _) => None,
                (
                    Some(_),
                    CredentialMode::Literal(text) | CredentialMode::QuotedOnlyLiteral(text),
                ) => Some(text.to_string()),
                (Some(crypto), CredentialMode::HexOrFallback(fallback)) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        if is_even_hex(&raw) {
                            let lowered = raw.to_ascii_lowercase();
                            crypto.hmac_hex(
                                b"frasm-cred-hex-v1",
                                lowered.as_bytes(),
                                lowered.len() / 2,
                            )
                        } else {
                            fallback.to_string()
                        }
                    })
                }
                (Some(crypto), CredentialMode::FixedHex(byte_len)) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        let normalized = if is_even_hex(&raw) {
                            raw.to_ascii_lowercase()
                        } else {
                            raw
                        };
                        crypto.hmac_hex(b"frasm-cred-hex-v1", normalized.as_bytes(), byte_len)
                    })
                }
                (Some(crypto), CredentialMode::SameLengthHex) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        let normalized = if is_even_hex(&raw) {
                            raw.to_ascii_lowercase()
                        } else {
                            raw
                        };
                        let byte_len = if is_even_hex(&normalized) {
                            (normalized.len() / 2).max(1)
                        } else {
                            8
                        };
                        crypto.hmac_hex(b"frasm-cred-hex-v1", normalized.as_bytes(), byte_len)
                    })
                }
                (Some(crypto), CredentialMode::HexIfHexElseLiteral(text)) => {
                    decode_token_text(*val_tok, val_slice).map(|raw| {
                        if is_even_hex(&raw) {
                            let lowered = raw.to_ascii_lowercase();
                            crypto.hmac_hex(
                                b"frasm-cred-hex-v1",
                                lowered.as_bytes(),
                                lowered.len() / 2,
                            )
                        } else {
                            text.to_string()
                        }
                    })
                }
                (Some(crypto), CredentialMode::HmacU16) => {
                    let mapped = crypto.anonymize_u16(b"frasm-cred-u16-v1", val_slice);
                    Some(format!("0x{mapped:04x}"))
                }
                (Some(crypto), CredentialMode::HmacU32) => {
                    let mapped = crypto.anonymize_u32(b"frasm-cred-u32-v1", val_slice);
                    if val_slice.starts_with("0x") || val_slice.starts_with("0X") {
                        Some(format!("0x{mapped:08x}"))
                    } else {
                        Some(mapped.to_string())
                    }
                }
            };
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Credentials,
                *val_tok,
                val_span,
                replacement,
            );
            return Some(2);
        }
    }

    // Category 1 CIDRs in routing/LSP protocols (`bgp`, `rip`, `ldp`, `rpkirtr`, `babel`, `lspping`).
    if matches!(
        (protocol, keyword),
        (
            Protocol::Bgp | Protocol::Rip | Protocol::Ldp | Protocol::Rpkirtr | Protocol::Babel,
            "prefix" | "nlri"
        ) | (Protocol::Bgp, "withdraw")
            | (Protocol::Lspping, "fec")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
        && let Some(cidr_result) = try_anonymize_cidr(&raw_text, engine)
    {
        if let Some(mapped) = cidr_result {
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Ip,
                *val_tok,
                val_span,
                engine.map(|_| mapped),
            );
        }
        return Some(2);
    }

    // Category 1 AMS 6-octet NetIDs (`targetnetid`, `srcnetid`).
    if protocol == Protocol::Ams
        && matches!(keyword, "targetnetid" | "srcnetid")
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
        && let Some(netid_result) = try_anonymize_ams_netid(&raw_text, engine)
    {
        if let Some(mapped) = netid_result {
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::Ip,
                *val_tok,
                val_span,
                engine.map(|_| mapped),
            );
        }
        return Some(2);
    }

    // DNS/mDNS/LLMNR/NBNS/DoH `rdata` (IP -> Cat 1; domain/MX/TXT -> Cat 3).
    if matches!(
        protocol,
        Protocol::Dns | Protocol::Mdns | Protocol::Llmnr | Protocol::Nbns | Protocol::Doh
    ) && keyword == "rdata"
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        if let Some((category, mapped_opt)) = transform_dns_rdata(&raw_text, options, engine) {
            push_value_edit(
                edits, inventory, options, category, *val_tok, val_span, mapped_opt,
            );
        }
        return Some(2);
    }

    // Category 1 / Category 3 IP-or-hostname fields (`addr`, `hosthdr`, `nodeid`).
    if matches!(
        (protocol, keyword),
        (
            Protocol::Lldp
                | Protocol::Cdp
                | Protocol::Socks
                | Protocol::Wsdiscovery
                | Protocol::Gtpc
                | Protocol::Sccp
                | Protocol::H323
                | Protocol::Lsdp,
            "addr" | "rasaddr"
        ) | (
            Protocol::Http
                | Protocol::Doh
                | Protocol::Ocsp
                | Protocol::Ssdp
                | Protocol::Ntlm
                | Protocol::Pkixtsp,
            "hosthdr"
        ) | (
            Protocol::Ipp | Protocol::Git | Protocol::Pmproxy,
            "targethost"
        ) | (Protocol::Msnlb, "clusterip" | "hostip")
            | (Protocol::Sap, "originip" | "groupip")
            | (Protocol::Nano, "peerip")
            | (Protocol::Packetbb, "originip")
            | (Protocol::Megaco, "mid")
            | (Protocol::Pfcp, "nodeid")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        if let Some(ip_result) = try_anonymize_ip_or_hostport(&raw_text, engine) {
            if let Some(mapped) = ip_result {
                push_value_edit(
                    edits,
                    inventory,
                    options,
                    ConfidentialCategory::Ip,
                    *val_tok,
                    val_span,
                    engine.map(|_| mapped),
                );
            }
            return Some(2);
        }
        if matches!(keyword, "hosthdr" | "nodeid") {
            let mapped = engine.map(|crypto| crypto.pseudonymize_domain(&raw_text));
            push_value_edit(
                edits,
                inventory,
                options,
                ConfidentialCategory::NamesAndIds,
                *val_tok,
                val_span,
                mapped,
            );
            return Some(2);
        }
        let mapped = engine
            .map(|crypto| crypto.pseudonymize_identifier(b"frasm-addr-v1", "node", &raw_text));
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            mapped,
        );
        return Some(2);
    }

    // Category 1 / Category 3 SIP headers & URIs.
    if protocol == Protocol::Sip
        && matches!(
            keyword,
            "uri" | "from" | "to" | "via" | "contact" | "callid"
        )
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        let (ip_hit, name_hit, rebuilt) = transform_sip_value(&raw_text, options, engine);
        if ip_hit {
            inventory.record(ConfidentialCategory::Ip);
        }
        if name_hit {
            inventory.record(ConfidentialCategory::NamesAndIds);
        }
        if ((ip_hit && options.obfuscate_ips) || (name_hit && options.obfuscate_names_and_ids))
            && engine.is_some()
        {
            edits.push(TextEdit {
                start: val_span.start,
                end: val_span.end,
                replacement: format_replacement_token(*val_tok, &rebuilt),
            });
        }
        return Some(2);
    }

    // Category 1 / Category 3 URI / URL fields.
    if matches!(
        (protocol, keyword),
        (
            Protocol::Http
                | Protocol::Doh
                | Protocol::Ocsp
                | Protocol::Ntlm
                | Protocol::Icap
                | Protocol::Rtsp,
            "uri"
        ) | (Protocol::Coap, "uripath")
            | (Protocol::Opcua, "endpointurl")
            | (Protocol::Slp, "url")
            | (Protocol::Ssdp, "location")
            | (Protocol::Wsdiscovery, "xaddrs")
            | (Protocol::Trdp, "srcuri" | "dsturi")
            | (Protocol::Wsp, "uri")
            | (Protocol::Wtp, "wspuri")
            | (Protocol::Icp, "url")
            | (Protocol::Ipp, "printeruri")
            | (Protocol::Cups, "uri")
            | (Protocol::Msrp, "topath" | "frompath")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
        && let Some(raw_text) = decode_token_text(*val_tok, val_slice)
    {
        let (ip_hit, name_hit, rebuilt) = transform_uri_or_url(&raw_text, options, engine);
        if ip_hit {
            inventory.record(ConfidentialCategory::Ip);
        }
        if name_hit {
            inventory.record(ConfidentialCategory::NamesAndIds);
        }
        if ((ip_hit && options.obfuscate_ips) || (name_hit && options.obfuscate_names_and_ids))
            && engine.is_some()
        {
            edits.push(TextEdit {
                start: val_span.start,
                end: val_span.end,
                replacement: format_replacement_token(*val_tok, &rebuilt),
            });
        }
        return Some(2);
    }

    // Category 3 `doip vin` (17-char uppercase alphanumeric) and `gtpc imsi` (15-digit numeric).
    if protocol == Protocol::Doip
        && keyword == "vin"
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_vin(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    if matches!(
        (protocol, keyword),
        (
            Protocol::Gtpc | Protocol::Lcsap | Protocol::Sgsap | Protocol::Ulp,
            "imsi"
        ) | (Protocol::Ulp, "msisdn")
    ) && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_imsi(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 3 domain-style fields.
    if is_domain_modifier(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| crypto.pseudonymize_domain(&raw))
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    // Category 3 generic L7 identifier/name/path/topic/RAN fields.
    if let Some((domain_tag, prefix)) = generic_identity_modifier(protocol, keyword)
        && let Some((val_tok, val_span, val_slice)) = tokens.get(index + 1)
        && is_string_or_ident(*val_tok)
    {
        let replacement = engine.and_then(|crypto| {
            decode_token_text(*val_tok, val_slice).map(|raw| {
                if matches!(
                    (protocol, keyword),
                    (Protocol::Ngap | Protocol::S1ap, "naspdu")
                ) && is_even_hex(&raw)
                {
                    let lowered = raw.to_ascii_lowercase();
                    crypto.hmac_hex(domain_tag, lowered.as_bytes(), (lowered.len() / 2).max(1))
                } else if matches!(
                    (protocol, keyword),
                    (Protocol::Ngap | Protocol::S1ap | Protocol::Hnbap, "plmn")
                ) {
                    String::from("00101")
                } else if matches!(keyword, "path" | "uripath") && raw.starts_with('/') {
                    pseudonymize_path_and_query(&raw, Some(crypto)).1
                } else {
                    crypto.pseudonymize_identifier(domain_tag, prefix, &raw)
                }
            })
        });
        push_value_edit(
            edits,
            inventory,
            options,
            ConfidentialCategory::NamesAndIds,
            *val_tok,
            val_span,
            replacement,
        );
        return Some(2);
    }

    None
}

/// Applies non-overlapping byte-span replacements to `source` in a single left-to-right pass.
pub(super) fn apply_text_edits(source: &str, edits: &mut [TextEdit]) -> String {
    if edits.is_empty() {
        return source.to_string();
    }
    edits.sort_by_key(|edit| (edit.start, edit.end));
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for edit in edits.iter() {
        if edit.start < cursor || edit.end > source.len() || edit.start > edit.end {
            continue;
        }
        output.push_str(&source[cursor..edit.start]);
        output.push_str(&edit.replacement);
        cursor = edit.end;
    }
    output.push_str(&source[cursor..]);
    output
}

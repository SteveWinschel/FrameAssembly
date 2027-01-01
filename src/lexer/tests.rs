//! Unit tests for the FrameAssembly `logos` lexical analyzer (`src/lexer/mod.rs`).
//!
//! Verifies regex priority disambiguation between 4-octet IPv4 addresses (`Token::IpAddress`),
//! dotted ASN.1 Object Identifiers (`Token::OidStr`), signed/unsigned integer and hexadecimal
//! numeric literals (`Token::Number`), IEEE 802.3 MAC addresses (`Token::MacAddress`), IPv6
//! colons, strict-lowercase time suffixes (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`), flexible user-defined
//! identifiers (`fw-dmz-01`, `core_sw`), and all strict-lowercase `[a-z0-9]+` protocol keywords.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]

use super::*;

/// Verifies that 4-octet IPv4 addresses are tokenized as `Token::IpAddress` rather than `Token::OidStr`.
#[test]
fn test_ip_address_not_shadowed_by_oid() {
    let input = "192.168.1.1 10.0.0.1";
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 2);
    assert_eq!(tokens[0].0, Token::IpAddress("192.168.1.1"));
    assert_eq!(tokens[1].0, Token::IpAddress("10.0.0.1"));
}

/// Verifies tokenization of leading-dot and multi-arc OIDs alongside positive and negative numbers.
#[test]
fn test_oid_leading_dot_and_numbers() {
    let input = ".1.3.6.1.4.1 1.3.6.1.2.1.1.1.0 100 -42";
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 4);
    assert_eq!(tokens[0].0, Token::OidStr(".1.3.6.1.4.1"));
    assert_eq!(tokens[1].0, Token::OidStr("1.3.6.1.2.1.1.1.0"));
    assert_eq!(tokens[2].0, Token::Number("100"));
    assert_eq!(tokens[3].0, Token::Number("-42"));
}

/// Verifies tokenization of IPv6 addresses and colon-delimited MAC addresses.
#[test]
fn test_ipv6_and_mac_addresses() {
    let input = "fe80::1 ::1 2001:db8::1 00:11:22:33:44:55";
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 4);
    assert_eq!(tokens[0].0, Token::IpAddress("fe80::1"));
    assert_eq!(tokens[1].0, Token::IpAddress("::1"));
    assert_eq!(tokens[2].0, Token::IpAddress("2001:db8::1"));
    assert_eq!(tokens[3].0, Token::MacAddress("00:11:22:33:44:55"));
}

/// Verifies tokenization of `hexpayload` and strict-lowercase duration time unit suffixes.
#[test]
fn test_hexpayload_and_time_units() {
    let input = "hexpayload 5ns 10us 20ms 1s 2m 3h 4d";
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 15);
    assert_eq!(tokens[0].0, Token::HexPayload);
    assert_eq!(tokens[1].0, Token::Number("5"));
    assert_eq!(tokens[2].0, Token::Ns);
    assert_eq!(tokens[3].0, Token::Number("10"));
    assert_eq!(tokens[4].0, Token::Us);
    assert_eq!(tokens[5].0, Token::Number("20"));
    assert_eq!(tokens[6].0, Token::Ms);
    assert_eq!(tokens[7].0, Token::Number("1"));
    assert_eq!(tokens[8].0, Token::S);
    assert_eq!(tokens[9].0, Token::Number("2"));
    assert_eq!(tokens[10].0, Token::M);
    assert_eq!(tokens[11].0, Token::Number("3"));
    assert_eq!(tokens[12].0, Token::H);
    assert_eq!(tokens[13].0, Token::Number("4"));
    assert_eq!(tokens[14].0, Token::D);
}

/// Verifies tokenization of escaped string literals.
#[test]
fn test_string_escapes_tokenization() {
    let input = r#""hello\r\n\x41\u0042\"world\\""#;
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].0, Token::StringLit(input));
}

/// Verifies strict-lowercase `[a-z0-9]+` keywords, promoted sub-keywords, unified tokens,
/// rejection of `loop`, and normalization suggestions for uppercase/snake_case/kebab-case typos.
#[test]
fn test_strict_lowercase_keywords_and_flexible_identifiers() {
    let valid_kw = "host flow capture wait tcp syn ack sackperm agentip hellotime whois pkttype read write nop error shutdownack echorequest innervlan clienthello hosthdr transporthdr";
    let kw_tokens: Vec<Token<'_>> = lex(valid_kw)
        .unwrap()
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    assert_eq!(
        kw_tokens,
        vec![
            Token::Host,
            Token::Flow,
            Token::Capture,
            Token::Wait,
            Token::Kw("tcp"),
            Token::Kw("syn"),
            Token::Kw("ack"),
            Token::Kw("sackperm"),
            Token::Kw("agentip"),
            Token::Kw("hellotime"),
            Token::Kw("whois"),
            Token::Kw("pkttype"),
            Token::Kw("read"),
            Token::Kw("write"),
            Token::Kw("nop"),
            Token::Kw("error"),
            Token::Kw("shutdownack"),
            Token::Kw("echorequest"),
            Token::Kw("innervlan"),
            Token::Kw("clienthello"),
            Token::Kw("hosthdr"),
            Token::Kw("transporthdr"),
        ]
    );

    let non_kw = "HOST loop LOOP echo_request client-hello SACK_PERM WHO_IS fw-dmz-01->core_sw_02";
    let non_kw_tokens: Vec<Token<'_>> = lex(non_kw)
        .unwrap()
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    assert_eq!(
        non_kw_tokens,
        vec![
            Token::Ident("HOST"),
            Token::Ident("loop"),
            Token::Ident("LOOP"),
            Token::Ident("echo_request"),
            Token::Ident("client-hello"),
            Token::Ident("SACK_PERM"),
            Token::Ident("WHO_IS"),
            Token::Ident("fw-dmz-01"),
            Token::RightArrow,
            Token::Ident("core_sw_02"),
        ]
    );

    assert_eq!(suggest_normalized_keyword("HOST").as_deref(), Some("host"));
    assert_eq!(
        suggest_normalized_keyword("echo_request").as_deref(),
        Some("echorequest")
    );
    assert_eq!(
        suggest_normalized_keyword("client-hello").as_deref(),
        Some("clienthello")
    );
    assert_eq!(suggest_normalized_keyword("host"), None);
    assert_eq!(suggest_normalized_keyword("fw-dmz-01"), None);
}

/// Verifies native tokenization of colon-separated, hyphen-separated, and Cisco dotted-quad MAC addresses.
#[test]
fn test_multi_format_mac_tokenization() {
    let input = "00:1a:2b:3c:4d:5e 00-1A-2B-3C-4D-5E 001a.2b3c.4d5e";
    let tokens = lex(input).unwrap();
    assert_eq!(tokens.len(), 3);
    assert_eq!(tokens[0].0, Token::MacAddress("00:1a:2b:3c:4d:5e"));
    assert_eq!(tokens[1].0, Token::MacAddress("00-1A-2B-3C-4D-5E"));
    assert_eq!(tokens[2].0, Token::MacAddress("001a.2b3c.4d5e"));
}

/// Verifies that common non-programmer lexical mistakes produce plain-English hints without compiler jargon.
#[test]
fn test_plain_english_lexer_error_hints() {
    use miette::Diagnostic;

    let cases = [
        ("# router config", "comments in .frasm start with '//'"),
        ("/* block */", "block comments are not supported"),
        ("*/", "block comments are not supported"),
        ("1..=5", "replace '..=' with '..'"),
        ("host a { ip '10.0.0.1' }", "single quotes are not used"),
        (
            "host a = { ip 10.0.0.1 }",
            "assignment symbol '=' is not used",
        ),
        (
            "host a { ip: 10.0.0.1 }",
            "assignment symbol ':' is not used",
        ),
        (
            "a -> b tcp [syn]",
            "square brackets '[' and ']' are not used",
        ),
        ("host a { ip 10.0.0.1; }", "semicolons are not needed"),
        (
            "+5ms a -> b tcp syn",
            "relative delay prefixes like '+5ms' are not used",
        ),
    ];

    for (src, expected_hint) in cases {
        let err = lex(src).unwrap_err();
        let combined = format!(
            "{} {}",
            err,
            err.help()
                .map(|help_text| help_text.to_string())
                .unwrap_or_default()
        );
        assert!(
            combined.contains(expected_hint),
            "For input `{src}`, expected diagnostic containing `{expected_hint}`, got `{combined}`"
        );
        assert!(!combined.contains("AST"));
    }
}

/// Verifies modifier tokens and `copies` / `iterations` tokenize cleanly without colliding with identifiers.
#[test]
fn test_wave1_modifier_tokens_and_copies_iterations() {
    let input = "copies iterations comment fcs badfcs routeralert badipchecksum badchecksum nochecksum sackblock tcpmd5 tfo shutdowncomplete";
    let tokens: Vec<Token<'_>> = lex(input)
        .unwrap()
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    assert_eq!(
        tokens,
        vec![
            Token::Copies,
            Token::Iterations,
            Token::Comment,
            Token::Kw("fcs"),
            Token::Kw("badfcs"),
            Token::Kw("routeralert"),
            Token::Kw("badipchecksum"),
            Token::Kw("badchecksum"),
            Token::Kw("nochecksum"),
            Token::Kw("sackblock"),
            Token::Kw("tcpmd5"),
            Token::Kw("tfo"),
            Token::Kw("shutdowncomplete"),
        ]
    );
}

/// Verifies single-line string literal termination and paste-recovery spans/hints for
/// unclosed quotes, invisible Unicode spaces (`\u{00a0}`, `\u{200b}`), and broken/Unicode arrows.
#[test]
fn test_unclosed_string_invisible_unicode_and_arrow_lex_errors() {
    use miette::Diagnostic;

    let unclosed = "a -> b http get uri \"/unclosed\na -> b http get uri \"/next\"";
    let err = lex(unclosed).unwrap_err();
    match &err {
        crate::error::CompilerError::LexError { span, .. } => {
            assert_eq!(
                &unclosed[span.0..span.0 + span.1],
                "\"/unclosed",
                "unclosed quote span must stop at end-of-line"
            );
        }
        other => panic!("expected LexError, got {other:?}"),
    }
    let unclosed_combined = format!(
        "{} {}",
        err,
        err.help().map(|h| h.to_string()).unwrap_or_default()
    );
    assert!(unclosed_combined.contains("missing closing '\"'"));

    let cases = [
        (
            "host\u{00a0}a { ip 10.0.0.1 }",
            "non-breaking space",
            (4, 2),
        ),
        ("host\u{200b}a { ip 10.0.0.1 }", "zero-width space", (4, 3)),
        ("a --> b tcp syn", "replace '-->' with '->'", (2, 3)),
        ("a <-- b tcp syn", "replace '<--' with '<-'", (2, 3)),
        ("a => b tcp syn", "replace '=>' with '->'", (2, 2)),
        (
            "a \u{2192} b tcp syn",
            "replace '\u{2192}' with '->'",
            (2, 3),
        ),
        (
            "a \u{2190} b tcp syn",
            "replace '\u{2190}' with '<-'",
            (2, 3),
        ),
    ];

    for (src, expected_msg, expected_span) in cases {
        let lex_err = lex(src).unwrap_err();
        match &lex_err {
            crate::error::CompilerError::LexError { span, .. } => {
                assert_eq!(*span, expected_span, "bad span for `{src}`");
            }
            other => panic!("expected LexError, got {other:?}"),
        }
        let combined = format!(
            "{} {}",
            lex_err,
            lex_err
                .help()
                .map(|help_text| help_text.to_string())
                .unwrap_or_default()
        );
        assert!(
            combined.contains(expected_msg),
            "For input `{src}`, expected `{expected_msg}`, got `{combined}`"
        );
    }
}

/// Verifies RFC 4291 tightened IPv6 tokenization (rejecting single-colon `face:`/`80:`) and `lex_with_slices` parity.
#[test]
fn test_ipv6_regex_tightening_and_lex_with_slices() {
    for bad in ["face:", "80:", "a:b", "10.0.0.1:80"] {
        assert!(
            lex(bad).is_err(),
            "single-colon `{bad}` must not lex as an IPv6 Token::IpAddress"
        );
    }
    let valid =
        ":: ::1 ::ffff:192.0.2.1 fe80::1 2001:db8:: 2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    let tokens = lex(valid).unwrap();
    let with_slices = lex_with_slices(valid).unwrap();
    assert_eq!(tokens.len(), 6);
    assert_eq!(with_slices.len(), 6);
    for ((token_a, span_a), (token_b, span_b, slice)) in tokens.iter().zip(with_slices.iter()) {
        assert!(matches!(token_a, Token::IpAddress(_)));
        assert_eq!(token_a, token_b);
        assert_eq!(span_a, span_b);
        assert_eq!(*slice, &valid[span_a.clone()]);
    }
}

/// Verifies v4.0.0 `DotDot`, `Slash`, IPv6 range splitting, signed hex literals, and new keywords.
#[test]
fn test_v4_tokens_ranges_cidr_and_signed_hex() {
    let range_tokens: Vec<Token<'_>> = lex("2001:db8::1..2001:db8::ff 10.20.0.0/16 -0x10 1..5")
        .unwrap()
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    assert_eq!(
        range_tokens,
        vec![
            Token::IpAddress("2001:db8::1"),
            Token::DotDot,
            Token::IpAddress("2001:db8::ff"),
            Token::IpAddress("10.20.0.0"),
            Token::Slash,
            Token::Number("16"),
            Token::Number("-0x10"),
            Token::Number("1"),
            Token::DotDot,
            Token::Number("5"),
        ]
    );

    let kw_src = "config defaults modules mtu seed session packet protocol duration string capturestart typing implicit explicit random ipv4 ipv6 cidr netmask hex";
    let kw_tokens: Vec<Token<'_>> = lex(kw_src).unwrap().into_iter().map(|(t, _)| t).collect();
    assert_eq!(kw_tokens.len(), 20);
    assert!(kw_tokens.iter().all(|t| matches!(t, Token::Kw(_))));

    let removed_src = "compile repeat iterate sweep implicitsweep maxmtu randomseed randomip randomwait randompayloadlength defaultwait defaultttl defaultsrcport defaultwindow defaultipid perhost perconnection perpacket static use std import";
    let removed_tokens: Vec<Token<'_>> = lex(removed_src)
        .unwrap()
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    assert_eq!(removed_tokens.len(), 22);
    assert!(removed_tokens.iter().all(|t| matches!(t, Token::Ident(_))));
}

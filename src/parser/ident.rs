//! Identifier, contextual keyword, and string escape parsing utilities for FrameAssembly.
//!
//! Because FrameAssembly defines strict-lowercase protocol names and modifier keywords
//! across all 206 supported protocols, users may freely choose uppercase, snake_case, hyphenated,
//! or contextual keywords (such as `fw-dmz-01`, `core_sw`, `dns`, `cdp`, `ngap`, `kafka`,
//! `get`, or `server`) for `host` and `flow` identifiers and unquoted barewords. This module
//! provides [`parse_spanned_ident`], [`parse_ident`], [`parse_any_str`], and [`unescape_string`]
//! to resolve zero-copy source-spanned identifiers, string-like arguments, and C-style escapes.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use winnow::ModalResult as PResult;
use winnow::combinator::alt;
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::Spanned;
use crate::lexer::Token;

use super::{Stream, parse_raw_string_lit};

/// Helper to parse an identifier or contextual keyword, returning its zero-copy spanned slice.
pub(crate) fn parse_spanned_ident<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<Spanned<&'a str>> {
    let (_token, span, slice) = any
        .verify(|(token, _, _)| {
            !matches!(
                token,
                Token::RightArrow
                    | Token::LeftArrow
                    | Token::LBrace
                    | Token::RBrace
                    | Token::LParen
                    | Token::RParen
                    | Token::Comma
                    | Token::DotDot
                    | Token::Slash
                    | Token::StringLit(_)
                    | Token::IpAddress(_)
                    | Token::MacAddress(_)
                    | Token::OidStr(_)
                    | Token::Number(_)
            )
        })
        .parse_next(input)?;

    Ok(Spanned::new(slice, (span.start, span.end - span.start)))
}

/// Helper to parse an identifier token and extract its string value.
pub(crate) fn parse_ident<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    parse_spanned_ident
        .map(|spanned| spanned.node)
        .parse_next(input)
}

/// Helper to parse any string-like token (quoted string, identifier, keyword, number, IP, MAC, or OID).
pub(crate) fn parse_any_str<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<&'a str> {
    alt((
        parse_raw_string_lit,
        parse_ident,
        any.verify_map(|(token, _, _)| match token {
            Token::Number(slice)
            | Token::IpAddress(slice)
            | Token::MacAddress(slice)
            | Token::OidStr(slice) => Some(slice),
            _ => None,
        }),
    ))
    .parse_next(input)
}

/// Parses a 2-digit hex escape (`\xHH`) from `chars`.
fn parse_hex_byte_escape(chars: &mut core::str::Chars<'_>) -> Result<u8, String> {
    let h1 = chars
        .next()
        .ok_or_else(|| "Incomplete \\x escape sequence".to_string())?;
    let h2 = chars
        .next()
        .ok_or_else(|| "Incomplete \\x escape sequence".to_string())?;
    if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return Err(alloc::format!("Invalid hex byte in \\x: {h1}{h2}"));
    }
    let hex_buf = [h1 as u8, h2 as u8];
    let hex_str =
        core::str::from_utf8(&hex_buf).map_err(|_| "Invalid ASCII hex digit in \\x".to_string())?;
    u8::from_str_radix(hex_str, 16)
        .map_err(|_| alloc::format!("Invalid hex byte in \\x: {}", hex_str))
}

/// Parses a `\uXXXX` or `\u{H..HHHHHH}` Unicode scalar escape from `chars`.
fn parse_unicode_escape(chars: &mut core::str::Chars<'_>) -> Result<char, String> {
    let first = chars
        .next()
        .ok_or_else(|| "Incomplete \\u escape sequence".to_string())?;
    if first == '{' {
        let mut hex = String::new();
        let mut closed = false;
        for ch in chars.by_ref() {
            if ch == '}' {
                closed = true;
                break;
            }
            if !ch.is_ascii_hexdigit() {
                return Err(alloc::format!("Invalid hex digit '{}' in \\u{{...}}", ch));
            }
            if hex.len() >= 6 {
                return Err("Too many hex digits in \\u{...} escape (expected 1..=6)".to_string());
            }
            hex.push(ch);
        }
        if !closed {
            return Err("Unclosed \\u{...} escape sequence".to_string());
        }
        if hex.is_empty() {
            return Err("Empty \\u{} escape sequence".to_string());
        }
        let code = u32::from_str_radix(&hex, 16)
            .map_err(|_| alloc::format!("Invalid unicode hex in \\u{{{}}}", hex))?;
        char::from_u32(code).ok_or_else(|| alloc::format!("Invalid unicode codepoint: {:x}", code))
    } else {
        let mut hex_buf = [0u8; 4];
        if !first.is_ascii_hexdigit() {
            return Err("Invalid ASCII hex digit in \\u".to_string());
        }
        hex_buf[0] = first as u8;
        for byte in &mut hex_buf[1..] {
            let ch = chars
                .next()
                .ok_or_else(|| "Incomplete \\u escape sequence".to_string())?;
            if !ch.is_ascii_hexdigit() {
                return Err("Invalid ASCII hex digit in \\u".to_string());
            }
            *byte = ch as u8;
        }
        let hex_str = core::str::from_utf8(&hex_buf)
            .map_err(|_| "Invalid ASCII hex digit in \\u".to_string())?;
        let code = u32::from_str_radix(hex_str, 16)
            .map_err(|_| alloc::format!("Invalid unicode hex in \\u: {}", hex_str))?;
        char::from_u32(code).ok_or_else(|| alloc::format!("Invalid unicode codepoint: {:x}", code))
    }
}

/// Decodes string escape sequences into both a UTF-8 [`String`] and raw wire octets in one pass.
///
/// # Errors
/// Returns an error message if an unknown, invalid, or incomplete escape sequence is encountered.
pub(crate) fn unescape_string_and_bytes(raw: &str) -> Result<(String, Vec<u8>), String> {
    if !raw.as_bytes().contains(&b'\\') {
        return Ok((raw.to_string(), raw.as_bytes().to_vec()));
    }
    let mut out_str = String::with_capacity(raw.len());
    let mut out_bytes = Vec::with_capacity(raw.len());
    let mut chars = raw.chars();
    let mut utf8_buf = [0u8; 4];
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('r') => {
                    out_str.push('\r');
                    out_bytes.push(b'\r');
                }
                Some('n') => {
                    out_str.push('\n');
                    out_bytes.push(b'\n');
                }
                Some('t') => {
                    out_str.push('\t');
                    out_bytes.push(b'\t');
                }
                Some('0') => {
                    out_str.push('\0');
                    out_bytes.push(0);
                }
                Some('\\') => {
                    out_str.push('\\');
                    out_bytes.push(b'\\');
                }
                Some('"') => {
                    out_str.push('"');
                    out_bytes.push(b'"');
                }
                Some('\'') => {
                    out_str.push('\'');
                    out_bytes.push(b'\'');
                }
                Some('x') => {
                    let byte = parse_hex_byte_escape(&mut chars)?;
                    out_str.push(byte as char);
                    out_bytes.push(byte);
                }
                Some('u') => {
                    let scalar = parse_unicode_escape(&mut chars)?;
                    out_str.push(scalar);
                    out_bytes.extend_from_slice(scalar.encode_utf8(&mut utf8_buf).as_bytes());
                }
                Some(other) => return Err(alloc::format!("Unknown escape sequence '\\{other}'")),
                None => return Err("Dangling backslash at end of string".to_string()),
            }
        } else {
            out_str.push(ch);
            out_bytes.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        }
    }
    Ok((out_str, out_bytes))
}

/// Decodes string escape sequences (`\r`, `\n`, `\t`, `\0`, `\\`, `\"`, `\'`, `\xHH`, `\uXXXX`, `\u{...}`).
///
/// # Errors
/// Returns an error message if an unknown, invalid, or incomplete escape sequence is encountered.
pub fn unescape_string(raw: &str) -> Result<String, String> {
    if !raw.as_bytes().contains(&b'\\') {
        return Ok(raw.to_string());
    }
    let mut unescaped = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('r') => unescaped.push('\r'),
                Some('n') => unescaped.push('\n'),
                Some('t') => unescaped.push('\t'),
                Some('0') => unescaped.push('\0'),
                Some('\\') => unescaped.push('\\'),
                Some('"') => unescaped.push('"'),
                Some('\'') => unescaped.push('\''),
                Some('x') => unescaped.push(parse_hex_byte_escape(&mut chars)? as char),
                Some('u') => unescaped.push(parse_unicode_escape(&mut chars)?),
                Some(other) => return Err(alloc::format!("Unknown escape sequence '\\{other}'")),
                None => return Err("Dangling backslash at end of string".to_string()),
            }
        } else {
            unescaped.push(ch);
        }
    }
    Ok(unescaped)
}

/// Decodes string escape sequences into raw wire bytes, emitting `\xHH` (`0x00..=0xFF`) as exact
/// single octets while encoding Unicode characters and `\uXXXX` / `\u{...}` codepoints as UTF-8.
///
/// # Errors
/// Returns an error message if an unknown, invalid, or incomplete escape sequence is encountered.
pub fn unescape_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let mut unescaped = Vec::with_capacity(raw.len());
    let mut chars = raw.chars();
    let mut utf8_buf = [0u8; 4];
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('r') => unescaped.push(b'\r'),
                Some('n') => unescaped.push(b'\n'),
                Some('t') => unescaped.push(b'\t'),
                Some('0') => unescaped.push(0),
                Some('\\') => unescaped.push(b'\\'),
                Some('"') => unescaped.push(b'"'),
                Some('\'') => unescaped.push(b'\''),
                Some('x') => unescaped.push(parse_hex_byte_escape(&mut chars)?),
                Some('u') => {
                    let scalar = parse_unicode_escape(&mut chars)?;
                    unescaped.extend_from_slice(scalar.encode_utf8(&mut utf8_buf).as_bytes());
                }
                Some(other) => return Err(alloc::format!("Unknown escape sequence '\\{other}'")),
                None => return Err("Dangling backslash at end of string".to_string()),
            }
        } else {
            unescaped.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        }
    }
    Ok(unescaped)
}

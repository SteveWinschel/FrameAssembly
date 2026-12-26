//! ManageSieve Mail Filter Management (`sieve`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5804 (<https://datatracker.ietf.org/doc/html/rfc5804>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SieveSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sieve` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x43, 0x41, 0x50, 0x41, 0x42, 0x49, 0x4C, 0x49, 0x54, 0x59, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `sieve` wire payload from `spec` and `payload_bytes`.
pub fn build_sieve_payload(
    _ctx: &WireContext<'_>,
    spec: &SieveSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SieveSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut text = String::with_capacity(64);
    if let Some(status) = spec.status.map(dec) {
        if let Some(cap) = spec.capability.map(dec).filter(|c| !c.is_empty()) {
            let _ = write!(text, "\"{cap}\"\r\n");
        }
        text.push_str(&status);
        if let Some(code) = spec.respcode.map(dec).filter(|c| !c.is_empty()) {
            let _ = write!(text, " ({code})");
        }
        if let Some(msg) = spec.msg.map(dec).filter(|m| !m.is_empty()) {
            let _ = write!(text, " \"{msg}\"");
        }
        text.push_str("\r\n");
    } else if let Some(cap) = spec
        .capability
        .map(dec)
        .filter(|c| !c.is_empty() && spec.command.is_none())
    {
        let _ = write!(text, "\"{cap}\"\r\n");
    } else {
        let default_cmd = if spec.script.is_some() {
            "PUTSCRIPT"
        } else if spec.scriptname.is_some() {
            "GETSCRIPT"
        } else if spec.mechanism.is_some() || spec.authdata.is_some() {
            "AUTHENTICATE"
        } else {
            "CAPABILITY"
        };
        let cmd = spec
            .command
            .map(dec)
            .unwrap_or_else(|| String::from(default_cmd));
        text.push_str(&cmd);
        if cmd.eq_ignore_ascii_case("AUTHENTICATE") {
            let mech = spec
                .mechanism
                .map(dec)
                .unwrap_or_else(|| String::from("PLAIN"));
            let _ = write!(text, " \"{mech}\"");
            if let Some(ad) = spec.authdata.map(dec).filter(|a| !a.is_empty()) {
                let _ = write!(text, " \"{ad}\"");
            }
        } else if cmd.eq_ignore_ascii_case("PUTSCRIPT") {
            let name = spec.scriptname.map(dec).unwrap_or_default();
            let script = spec.script.map(dec).unwrap_or_default();
            let _ = write!(text, " \"{name}\" {{{}+}}\r\n{script}", script.len());
        } else if cmd.eq_ignore_ascii_case("CHECKSCRIPT") {
            let script = spec.script.map(dec).unwrap_or_default();
            let _ = write!(text, " {{{}+}}\r\n{script}", script.len());
        } else if let Some(name) = spec.scriptname.map(dec).filter(|n| !n.is_empty()) {
            let _ = write!(text, " \"{name}\"");
        }
        text.push_str("\r\n");
    }

    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

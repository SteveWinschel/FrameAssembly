//! Network News Transfer Protocol (NNTP) (`nntp`) wire payload builder.
//!
//! Standard: RFC 3977 / RFC 4643 (TCP 119).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::NntpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nntp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = b"CAPABILITIES\r\n";

/// Builds an `nntp` wire payload from `spec` and `payload_bytes`.
pub fn build_nntp_payload(
    _ctx: &WireContext<'_>,
    spec: &NntpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NntpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut line = String::new();
    let code = spec.statuscode.unwrap_or(0);
    if code != 0 {
        let text = spec.statustext.unwrap_or("OK");
        let _ = write!(line, "{code} {text}\r\n");
    } else if spec.posting {
        let text = spec.statustext.unwrap_or("Posting allowed");
        let _ = write!(line, "200 {text}\r\n");
    } else {
        let cmd = spec.cmd.unwrap_or("capabilities");
        line.push_str(&cmd.to_ascii_uppercase());
        if cmd == "authinfo" {
            if let Some(u) = spec.authuser
                && !u.is_empty()
            {
                let _ = write!(line, " USER {u}");
            } else if let Some(p) = spec.authpass
                && !p.is_empty()
            {
                let _ = write!(line, " PASS {p}");
            }
        } else {
            for val in [
                spec.listkw,
                spec.headername,
                spec.newsgroup,
                spec.range,
                spec.articleid,
            ]
            .into_iter()
            .flatten()
            {
                if !val.is_empty() {
                    let _ = write!(line, " {val}");
                }
            }
        }
        line.push_str("\r\n");
    }

    if let Some(ml) = spec.multiline
        && !ml.is_empty()
    {
        let _ = write!(line, "{ml}\r\n.\r\n");
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

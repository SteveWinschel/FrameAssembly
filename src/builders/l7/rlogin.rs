//! BSD Remote Login Protocol (`rlogin`) wire payload builder.
//!
//! Standard: RFC 1282 (TCP 513).

use alloc::format;
use alloc::vec::Vec;

use crate::ast::RloginSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rlogin` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = b"\0alice\0bob\0xterm/9600\0";

/// Builds an `rlogin` wire payload from `spec` and `payload_bytes`.
pub fn build_rlogin_payload(
    _ctx: &WireContext<'_>,
    spec: &RloginSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RloginSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if spec.controlmsg {
        let mut out = Vec::with_capacity(12 + payload_bytes.len());
        out.extend_from_slice(&[0xff, 0xff, b's', b's']);
        out.extend_from_slice(&spec.rows.unwrap_or(24).to_be_bytes());
        out.extend_from_slice(&spec.cols.unwrap_or(80).to_be_bytes());
        out.extend_from_slice(&spec.xpixel.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.ypixel.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let cuser = spec.clientuser.unwrap_or("alice");
    let suser = spec.serveruser.unwrap_or("bob");
    let ttype = spec.termtype.unwrap_or("xterm");
    let tspeed = spec.termspeed.unwrap_or(9600);
    let term = format!("{ttype}/{tspeed}");

    let mut out =
        Vec::with_capacity(4 + cuser.len() + suser.len() + term.len() + payload_bytes.len());
    out.push(0);
    out.extend_from_slice(cuser.as_bytes());
    out.push(0);
    out.extend_from_slice(suser.as_bytes());
    out.push(0);
    out.extend_from_slice(term.as_bytes());
    out.push(0);
    if let Some(raw) = spec.rawdata
        && !raw.is_empty()
    {
        out.extend_from_slice(raw.as_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}

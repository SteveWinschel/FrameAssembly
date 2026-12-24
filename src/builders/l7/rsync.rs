//! RSYNC File Synchroniser Protocol (`rsync`) wire payload builder.
//!
//! Standard: rsync daemon protocol (IANA TCP 873).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::RsyncSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rsync` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x40, 0x52, 0x53, 0x59, 0x4e, 0x43, 0x44, 0x3a, 0x20, 0x33, 0x31, 0x2e, 0x30, 0x0a,
];

/// Builds an `rsync` wire payload from `spec` and `payload_bytes`.
pub fn build_rsync_payload(
    _ctx: &WireContext<'_>,
    spec: &RsyncSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RsyncSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let kind = spec.kind.unwrap_or("greeting");
    let major = spec.major.unwrap_or(31);
    let minor = spec.minor.unwrap_or(0);
    let module = spec.module.unwrap_or("");
    let motd = spec.motd.unwrap_or("");
    let challenge = spec.challenge.unwrap_or("");
    let digest = spec.digest.unwrap_or("");
    let errtext = spec.errtext.unwrap_or("");
    let user = spec.user.unwrap_or("");
    let eol = if spec.crlf.unwrap_or(false) {
        "\r\n"
    } else {
        "\n"
    };

    let mut line = alloc::string::String::with_capacity(48);
    match kind {
        "authreq" => {
            let _ = write!(line, "@RSYNCD: AUTHREQD {challenge}{eol}");
        }
        "ok" => {
            let _ = write!(line, "@RSYNCD: OK{eol}");
        }
        "exit" => {
            let _ = write!(line, "@RSYNCD: EXIT{eol}");
        }
        "error" => {
            let _ = write!(line, "@ERROR: {errtext}{eol}");
        }
        "module" => {
            if !user.is_empty() {
                let _ = write!(line, "{module}\t{user}{eol}");
            } else {
                let _ = write!(line, "{module}\t{motd}{eol}");
            }
        }
        "motd" => {
            let _ = write!(line, "MOTD: {motd}{eol}");
        }
        _ => {
            if digest.is_empty() {
                let _ = write!(line, "@RSYNCD: {major}.{minor}{eol}");
            } else {
                let _ = write!(line, "@RSYNCD: {major}.{minor} {digest}{eol}");
            }
        }
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

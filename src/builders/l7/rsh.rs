//! BSD Remote Shell Protocol (`rsh`) wire payload builder.
//!
//! Standard: BSD `rsh` / `rcmd` Protocol (TCP 514).

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::ast::RshSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rsh` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = b"0\0alice\0bob\0id\0";

/// Builds an `rsh` wire payload from `spec` and `payload_bytes`.
pub fn build_rsh_payload(
    _ctx: &WireContext<'_>,
    spec: &RshSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RshSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if spec.keepalive {
        let mut out = Vec::with_capacity(2 + payload_bytes.len());
        out.extend_from_slice(b"0\0");
        out.extend_from_slice(payload_bytes);
        return out;
    }

    if spec.errbyte {
        let err = spec.errtext.unwrap_or("").as_bytes();
        let mut out = Vec::with_capacity(1 + err.len() + payload_bytes.len());
        out.push(u8::from(!err.is_empty()));
        out.extend_from_slice(err);
        out.extend_from_slice(payload_bytes);
        return out;
    }

    if spec.stdoutmode {
        let sd = spec.streamdata.unwrap_or("").as_bytes();
        let mut out = Vec::with_capacity(sd.len() + payload_bytes.len());
        out.extend_from_slice(sd);
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let port = spec.stderrport.unwrap_or(0).to_string();
    let cuser = spec.clientuser.unwrap_or("alice");
    let suser = spec.serveruser.unwrap_or("bob");
    let cmd = spec.command.unwrap_or("id");

    let mut out = Vec::with_capacity(
        port.len() + cuser.len() + suser.len() + cmd.len() + 4 + payload_bytes.len(),
    );
    out.extend_from_slice(port.as_bytes());
    out.push(0);
    out.extend_from_slice(cuser.as_bytes());
    out.push(0);
    out.extend_from_slice(suser.as_bytes());
    out.push(0);
    out.extend_from_slice(cmd.as_bytes());
    if !spec.noclientnul {
        out.push(0);
    }
    if let Some(sd) = spec.streamdata
        && !sd.is_empty()
    {
        out.extend_from_slice(sd.as_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}

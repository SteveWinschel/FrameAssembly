//! DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::TcpclSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tcpcl` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x64, 0x74, 0x6E, 0x21, 0x04, 0x00];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `tcpcl` wire payload from `spec` and `payload_bytes`.
pub fn build_tcpcl_payload(
    _ctx: &WireContext<'_>,
    spec: &TcpclSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TcpclSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let magic = spec.magic.map(dec).unwrap_or_else(|| String::from("dtn!"));
    let mut m4 = [0u8; 4];
    let mb = magic.as_bytes();
    let mn = mb.len().min(4);
    m4[..mn].copy_from_slice(&mb[..mn]);
    let version = spec.version.unwrap_or(4);

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.extend_from_slice(&m4);
    out.push(version);
    out.push(spec.flags.unwrap_or(0));

    if version == 3 && (spec.keepalive.is_some() || spec.eid.is_some()) {
        out.extend_from_slice(&spec.keepalive.unwrap_or(0).to_be_bytes());
        let eid = spec.eid.map(dec).unwrap_or_default();
        let eb = eid.as_bytes();
        let elen = u8::try_from(eb.len()).unwrap_or(u8::MAX);
        out.push(elen);
        out.extend_from_slice(&eb[..usize::from(elen)]);
    }
    if spec.pkttype.is_some() || spec.data.is_some() {
        out.push(spec.pkttype.unwrap_or(0));
        if let Some(d) = spec.data.as_deref() {
            out.extend_from_slice(d);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}

//! TiVoConnect Discovery Protocol (`tivoconnect`) wire payload builder.
//!
//! Standard: TiVoConnect Automatic Machine Discovery Protocol (IANA UDP/TCP 2190).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::TivoconnectSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tivoconnect` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x74, 0x69, 0x76, 0x6f, 0x63, 0x6f, 0x6e, 0x6e, 0x65, 0x63, 0x74, 0x3d, 0x31, 0x0a, 0x6d, 0x65,
    0x74, 0x68, 0x6f, 0x64, 0x3d, 0x62, 0x72, 0x6f, 0x61, 0x64, 0x63, 0x61, 0x73, 0x74, 0x0a, 0x70,
    0x6c, 0x61, 0x74, 0x66, 0x6f, 0x72, 0x6d, 0x3d, 0x70, 0x63, 0x0a, 0x6d, 0x61, 0x63, 0x68, 0x69,
    0x6e, 0x65, 0x3d, 0x68, 0x6f, 0x73, 0x74, 0x0a, 0x69, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x74, 0x79,
    0x3d, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x0a, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x73,
    0x3d, 0x54, 0x69, 0x56, 0x6f, 0x4d, 0x65, 0x64, 0x69, 0x61, 0x53, 0x65, 0x72, 0x76, 0x65, 0x72,
    0x3a, 0x38, 0x30, 0x2f, 0x68, 0x74, 0x74, 0x70, 0x0a,
];

/// Builds a `tivoconnect` wire payload from `spec` and `payload_bytes`.
pub fn build_tivoconnect_payload(
    _ctx: &WireContext<'_>,
    spec: &TivoconnectSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TivoconnectSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let eol = if spec.crlf.unwrap_or(false) {
        "\r\n"
    } else {
        "\n"
    };
    let mut text = alloc::string::String::with_capacity(128);
    let _ = write!(
        text,
        "tivoconnect={}{eol}method={}{eol}platform={}{eol}machine={}{eol}identity={}{eol}services={}{eol}",
        spec.version.unwrap_or(1),
        spec.method.unwrap_or("broadcast"),
        spec.platform.unwrap_or("pc"),
        spec.machine.unwrap_or("host"),
        spec.identity.unwrap_or("123456"),
        spec.services.unwrap_or("TiVoMediaServer:80/http"),
    );
    if let Some(sw) = spec.swversion
        && !sw.is_empty()
    {
        let _ = write!(text, "swversion={sw}{eol}");
    }
    if let Some(extra) = spec.extra
        && !extra.is_empty()
    {
        let _ = write!(text, "{extra}{eol}");
    }

    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

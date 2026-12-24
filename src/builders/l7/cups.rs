//! CUPS Browsing Protocol (`cups`) wire payload builder.
//!
//! Standard: CUPS Browsing Protocol (IANA UDP 631).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::CupsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `cups` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x36, 0x20, 0x33, 0x20, 0x69, 0x70, 0x70, 0x3a, 0x2f, 0x2f, 0x31, 0x30, 0x2e, 0x30, 0x2e, 0x30,
    0x2e, 0x31, 0x3a, 0x36, 0x33, 0x31, 0x2f, 0x70, 0x72, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x73, 0x2f,
    0x6c, 0x70, 0x20, 0x22, 0x4c, 0x61, 0x62, 0x22, 0x20, 0x22, 0x54, 0x65, 0x73, 0x74, 0x20, 0x50,
    0x72, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x22, 0x20, 0x22, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63,
    0x20, 0x50, 0x6f, 0x73, 0x74, 0x53, 0x63, 0x72, 0x69, 0x70, 0x74, 0x22, 0x0a,
];

/// Builds a `cups` wire payload from `spec` and `payload_bytes`.
pub fn build_cups_payload(
    _ctx: &WireContext<'_>,
    spec: &CupsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == CupsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let ptype = spec.ptype.unwrap_or(6);
    let state = spec.state.unwrap_or(3);
    let uri = spec.uri.unwrap_or("ipp://10.0.0.1:631/printers/lp");
    let location = spec.location.unwrap_or("Lab");
    let info = spec.info.unwrap_or("Test Printer");
    let makemodel = spec.makemodel.unwrap_or("Generic PostScript");
    let lease = spec.lease.unwrap_or(0);
    let jobcount = spec.jobcount.unwrap_or(0);
    let accepting = spec.accepting.unwrap_or(true);
    let shared = spec.shared.unwrap_or(true);

    let mut line = alloc::string::String::with_capacity(96);
    let _ = write!(
        line,
        "{ptype:x} {state} {uri} \"{location}\" \"{info}\" \"{makemodel}\""
    );
    if lease != 0 {
        let _ = write!(line, " lease-duration={lease}");
    }
    if jobcount != 0 {
        let _ = write!(line, " job-count={jobcount}");
    }
    if !accepting {
        line.push_str(" accepting=false");
    }
    if !shared {
        line.push_str(" shared=false");
    }
    line.push('\n');

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

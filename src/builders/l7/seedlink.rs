//! SeedLink Seismology Waveform Streaming (`seedlink`) Layer 7 wire payload builder.
//!
//! Standard: GEOFON SeedLink v3.1 Spec (<https://www.seiscomp.de/doc/apps/seedlink.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SeedlinkSpec;
use crate::builders::WireContext;

/// Default zero-modifier `seedlink` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x48, 0x45, 0x4C, 0x4C, 0x4F, 0x0D, 0x0A];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `seedlink` wire payload from `spec` and `payload_bytes`.
pub fn build_seedlink_payload(
    _ctx: &WireContext<'_>,
    spec: &SeedlinkSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SeedlinkSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut line = String::with_capacity(32);
    if let Some(resp) = spec.response.map(dec) {
        let _ = write!(line, "{resp}\r\n");
    } else {
        let default_cmd = if spec.station.is_some() || spec.network.is_some() {
            "STATION"
        } else if spec.selector.is_some() {
            "SELECT"
        } else if spec.seqnum.is_some() {
            "DATA"
        } else {
            "HELLO"
        };
        let cmd = spec
            .command
            .map(dec)
            .unwrap_or_else(|| String::from(default_cmd));
        line.push_str(&cmd);
        if cmd.eq_ignore_ascii_case("STATION") {
            let sta = spec.station.map(dec).unwrap_or_default();
            let net = spec.network.map(dec).unwrap_or_default();
            if !sta.is_empty() {
                let _ = write!(line, " {sta}");
            }
            if !net.is_empty() {
                let _ = write!(line, " {net}");
            }
        } else if cmd.eq_ignore_ascii_case("SELECT") {
            if let Some(sel) = spec.selector.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(line, " {sel}");
            }
        } else if (cmd.eq_ignore_ascii_case("DATA") || cmd.eq_ignore_ascii_case("FETCH"))
            && let Some(seq) = spec.seqnum.map(dec).filter(|s| !s.is_empty())
        {
            let _ = write!(line, " {seq}");
        }
        line.push_str("\r\n");
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

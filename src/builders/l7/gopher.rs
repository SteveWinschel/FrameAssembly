//! Gopher (`gopher`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1436.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GopherSpec;
use crate::builders::WireContext;

/// Builds a `gopher` wire payload from `spec` and `payload_bytes`.
pub fn build_gopher_payload(
    _ctx: &WireContext<'_>,
    spec: &GopherSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let selector = spec.selector.unwrap_or("/");
    let directory = spec.directory.unwrap_or(false);
    let mut line = String::new();
    if directory {
        let itemtype = spec.itemtype.unwrap_or(b'1') as char;
        let display = spec.display.unwrap_or("Home");
        let serverhost = spec.serverhost.unwrap_or("gopher.example");
        let port = spec.port.unwrap_or(70);
        let _ = write!(
            line,
            "{itemtype}{display}\t{selector}\t{serverhost}\t{port}\r\n"
        );
    } else if let Some(search) = spec.search
        && !search.is_empty()
    {
        let _ = write!(line, "{selector}\t{search}\r\n");
    } else {
        let _ = write!(line, "{selector}\r\n");
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

//! Gopher+ Extension Protocol (`gopherplus`) Layer 7 wire payload builder.
//!
//! Standard: Gopher+ Specification (<https://gopherproxy.meulie.net/gopher.floodgap.com/0/gopher/tech/Gopher+>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GopherplusSpec;
use crate::builders::WireContext;

/// Builds a `gopherplus` wire payload from `spec` and `payload_bytes`.
pub fn build_gopherplus_payload(
    _ctx: &WireContext<'_>,
    spec: &GopherplusSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let selector = spec.selector.unwrap_or("/doc");
    let plusflag = spec.plusflag.unwrap_or("+");
    let mut out_str = String::new();
    if let Some(display) = spec.display
        && !display.is_empty()
    {
        let it = spec.itemtype.unwrap_or("0");
        let host = spec.hosthdr.unwrap_or("gopher.example");
        let port = spec.portnum.unwrap_or(70);
        let _ = write!(
            out_str,
            "{it}{display}\t{selector}\t{host}\t{port}\t{plusflag}\r\n"
        );
    } else if let Some(search) = spec.search
        && !search.is_empty()
    {
        let _ = write!(out_str, "{selector}\t{search}\t{plusflag}\r\n");
    } else {
        let _ = write!(out_str, "{selector}\t{plusflag}\r\n");
    }
    if let Some(admin) = spec.admin
        && !admin.is_empty()
    {
        let _ = write!(out_str, "+ADMIN: {admin}\r\n");
    }
    if let Some(views) = spec.views
        && !views.is_empty()
    {
        let _ = write!(out_str, "+VIEWS: {views}\r\n");
    }
    if let Some(body) = spec.body
        && !body.is_empty()
    {
        let decoded = crate::parser::unescape_string(body).unwrap_or_else(|_| String::from(body));
        out_str.push_str(&decoded);
    }
    let mut out = Vec::with_capacity(out_str.len() + payload_bytes.len());
    out.extend_from_slice(out_str.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

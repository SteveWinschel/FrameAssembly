//! Git Smart Protocol (git://) (`git`) wire payload builder.
//!
//! Standard: Git Pack Protocol / pkt-line (IANA TCP 9418).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GitSpec;
use crate::builders::WireContext;

/// Default zero-modifier `git` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x30, 0x30, 0x33, 0x61, 0x67, 0x69, 0x74, 0x2d, 0x75, 0x70, 0x6c, 0x6f, 0x61, 0x64, 0x2d, 0x70,
    0x61, 0x63, 0x6b, 0x20, 0x2f, 0x72, 0x65, 0x70, 0x6f, 0x2e, 0x67, 0x69, 0x74, 0x00, 0x68, 0x6f,
    0x73, 0x74, 0x3d, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00,
    0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x32, 0x00,
];

/// Wraps `body` in a 4-hex-digit Git pkt-line length prefix.
fn wrap_pktline(body: &[u8], payload_bytes: &[u8]) -> Vec<u8> {
    let total = 4 + body.len();
    let mut out = Vec::with_capacity(total + payload_bytes.len());
    let mut hdr = alloc::string::String::with_capacity(4);
    let _ = write!(hdr, "{total:04x}");
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}

/// Builds a `git` wire payload from `spec` and `payload_bytes`.
pub fn build_git_payload(
    _ctx: &WireContext<'_>,
    spec: &GitSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == GitSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if spec.flush.unwrap_or(false) {
        let mut out = Vec::with_capacity(4 + payload_bytes.len());
        out.extend_from_slice(b"0000");
        out.extend_from_slice(payload_bytes);
        return out;
    }
    if spec.delim.unwrap_or(false) {
        let mut out = Vec::with_capacity(4 + payload_bytes.len());
        out.extend_from_slice(b"0001");
        out.extend_from_slice(payload_bytes);
        return out;
    }
    if spec.respend.unwrap_or(false) {
        let mut out = Vec::with_capacity(4 + payload_bytes.len());
        out.extend_from_slice(b"0002");
        out.extend_from_slice(payload_bytes);
        return out;
    }
    if let Some(pktline) = spec.pktline
        && !pktline.is_empty()
    {
        return wrap_pktline(pktline.as_bytes(), payload_bytes);
    }

    if let Some(ref oid) = spec.oid
        && !oid.is_empty()
    {
        let mut body = alloc::string::String::with_capacity(16 + oid.len() * 2);
        body.push_str("want ");
        for &b in oid {
            let _ = write!(body, "{b:02x}");
        }
        if let Some(caps) = spec.caps
            && !caps.is_empty()
        {
            body.push(' ');
            body.push_str(caps);
        }
        body.push('\n');
        return wrap_pktline(body.as_bytes(), payload_bytes);
    }

    let service = spec.service.unwrap_or("git-upload-pack");
    let repo = spec.repo.unwrap_or("/repo.git");
    let targethost = spec.targethost.unwrap_or("example.com");
    let gitver = spec.gitver.unwrap_or(2);
    let caps = spec.caps.unwrap_or("");

    let mut body =
        Vec::with_capacity(service.len() + repo.len() + targethost.len() + caps.len() + 32);
    body.extend_from_slice(service.as_bytes());
    body.push(b' ');
    body.extend_from_slice(repo.as_bytes());
    body.push(0);
    body.extend_from_slice(b"host=");
    body.extend_from_slice(targethost.as_bytes());
    body.push(0);
    if !caps.is_empty() {
        body.extend_from_slice(b"caps=");
        body.extend_from_slice(caps.as_bytes());
        body.push(0);
    }
    if gitver != 0 {
        let mut ver = alloc::string::String::new();
        let _ = write!(ver, "\0version={gitver}\0");
        body.extend_from_slice(ver.as_bytes());
    }
    wrap_pktline(&body, payload_bytes)
}

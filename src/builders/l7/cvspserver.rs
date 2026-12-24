//! CVS Password Server Protocol (cvspserver) (`cvspserver`) wire builder.
//!
//! Standard: CVS Client/Server Protocol Spec (TCP 2401).

use crate::ast::CvspserverSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `cvspserver` wire payload from `spec` and `payload_bytes`.
pub fn build_cvspserver_payload(
    _ctx: &WireContext<'_>,
    spec: &CvspserverSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut cmd = spec.command.unwrap_or("BEGIN AUTH REQUEST");
    if spec.auth == Some(true) {
        cmd = "BEGIN AUTH REQUEST";
    }
    if spec.verify == Some(true) {
        cmd = "BEGIN VERIFICATION REQUEST";
    }
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.extend_from_slice(cmd.as_bytes());
    body.push(b'\n');
    if let Some(r) = spec.root {
        body.extend_from_slice(r.as_bytes());
        body.push(b'\n');
    }
    if let Some(u) = spec.username {
        body.extend_from_slice(u.as_bytes());
        body.push(b'\n');
    }
    if let Some(p) = spec.password {
        body.extend_from_slice(p.as_bytes());
        body.push(b'\n');
    }
    if spec.auth == Some(true)
        || spec.verify == Some(true)
        || spec.root.is_some()
        || spec.username.is_some()
        || spec.password.is_some()
    {
        if spec.auth == Some(true) {
            body.extend_from_slice(b"END AUTH REQUEST\n");
        }
        if spec.verify == Some(true) {
            body.extend_from_slice(b"END VERIFICATION REQUEST\n");
        }
    }
    if let Some(v) = spec.validresp {
        body.extend_from_slice(b"Valid-responses ");
        body.extend_from_slice(v.as_bytes());
        body.push(b'\n');
    }
    if let Some(d) = spec.directory {
        body.extend_from_slice(b"Directory ");
        body.extend_from_slice(d.as_bytes());
        body.push(b'\n');
    }
    if let Some(e) = spec.entry {
        body.extend_from_slice(b"Entry ");
        body.extend_from_slice(e.as_bytes());
        body.push(b'\n');
    }
    if let Some(a) = spec.argument {
        body.extend_from_slice(b"Argument ");
        body.extend_from_slice(a.as_bytes());
        body.push(b'\n');
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

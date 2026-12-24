//! MIT Kerberos v4 (`krb4`) wire payload builder.
//!
//! Standard: RFC 1510 / MIT Kerberos v4.

use crate::ast::Krb4Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `krb4` wire payload from `spec` and `payload_bytes`.
pub fn build_krb4_payload(
    _ctx: &WireContext<'_>,
    spec: &Krb4Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(4);
    let mut msgtype = 2u8;
    if spec.kdcreq {
        msgtype = 2;
    }
    if spec.kdcreply {
        msgtype = 4;
    }
    if spec.apreq {
        msgtype = 6;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    if spec.littleendian {
        msgtype |= 0x01;
    }
    let name = spec.name.unwrap_or("user");
    let instance = spec.instance.unwrap_or("");
    let realm = spec.realm.unwrap_or("REALM");
    let lifetime = spec.lifetime.unwrap_or(120);
    let sname = spec.sname.unwrap_or("krbtgt");
    let sinstance = spec.sinstance.unwrap_or("REALM");

    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.push(version);
    body.push(msgtype);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(instance.as_bytes());
    body.push(0);
    body.extend_from_slice(realm.as_bytes());
    body.push(0);
    body.extend_from_slice(&[0x65, 0x53, 0xF1, 0x00]);
    body.push(lifetime);
    body.extend_from_slice(sname.as_bytes());
    body.push(0);
    body.extend_from_slice(sinstance.as_bytes());
    body.push(0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

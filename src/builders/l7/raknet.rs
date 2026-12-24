//! RakNet / Minecraft Bedrock UDP Protocol (`raknet`) wire payload builder.
//!
//! Standard: RakNet Offline/Connected Protocol (UDP 19132).

use alloc::vec::Vec;

use crate::ast::RaknetSpec;
use crate::builders::WireContext;

/// Default RakNet 16-byte offline message data ID magic.
const OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

/// Default zero-modifier `raknet` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbc, 0x61, 0x4e, 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe,
    0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x63,
];

/// Builds a `raknet` wire payload from `spec` and `payload_bytes`.
pub fn build_raknet_payload(
    _ctx: &WireContext<'_>,
    spec: &RaknetSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RaknetSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let msgid = spec.msgid.unwrap_or(1);
    let mut magic = OFFLINE_MAGIC;
    if let Some(ref m) = spec.magic {
        let n = m.len().min(16);
        magic[..n].copy_from_slice(&m[..n]);
    }
    let ts = spec.timestamp.unwrap_or(12_345_678);
    let guid = spec.clientguid.unwrap_or(99);
    let extra = spec.bodyhex.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(64 + extra.len() + payload_bytes.len());
    out.push(msgid);
    match msgid {
        0x05 => {
            out.extend_from_slice(&magic);
            out.push(spec.protover.unwrap_or(11));
            let mtu = usize::from(spec.mtusize.unwrap_or(1400)).max(18);
            out.resize(mtu, 0);
        }
        0x06 => {
            out.extend_from_slice(&magic);
            out.extend_from_slice(&guid.to_be_bytes());
            out.push(u8::from(spec.usesec));
            if spec.usesec {
                out.extend_from_slice(&spec.cookie.unwrap_or(0).to_be_bytes());
            }
            out.extend_from_slice(&spec.mtusize.unwrap_or(1400).to_be_bytes());
            out.extend_from_slice(extra);
        }
        0x1c => {
            let sid = spec.serverid.unwrap_or("").as_bytes();
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(&guid.to_be_bytes());
            out.extend_from_slice(&magic);
            out.extend_from_slice(&(sid.len() as u16).to_be_bytes());
            out.extend_from_slice(sid);
            out.extend_from_slice(extra);
        }
        _ => {
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(&magic);
            out.extend_from_slice(&guid.to_be_bytes());
            out.extend_from_slice(extra);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}

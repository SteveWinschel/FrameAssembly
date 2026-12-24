//! GlusterD Management RPC (`glustermgmt`) Layer 7 wire payload builder.
//!
//! Standard: GlusterFS XDR/ONC-RPC Spec.

use alloc::vec::Vec;

use crate::ast::GlustermgmtSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_onc_rpc_v2_call;

/// Default zero-modifier `glustermgmt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x28, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x12, 0xE5, 0xA1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Whether `glustermgmt` prefixes ONC-RPC v2 messages with a 4-byte RFC 5531 TCP record marker.
pub(crate) const TCP_RM: bool = true;

/// Byte offset of the ONC-RPC v2 header within `DEFAULT_BODY`.
const HDR_OFF: usize = 4;

/// Default `glustermgmt` ONC-RPC transaction identifier (`0x12345678`).
pub(crate) const DEFAULT_XID: u32 = 0x12345678;

/// Default `glustermgmt` ONC-RPC program number (`1238433`).
pub(crate) const DEFAULT_PROG: u32 = 1238433;

/// Default `glustermgmt` ONC-RPC program version (`1`).
pub(crate) const DEFAULT_VERS: u32 = 1;

/// Default `glustermgmt` ONC-RPC procedure number (`0`).
pub(crate) const DEFAULT_PROC: u32 = 0;

/// Converts an optional 1..=4 byte big-endian `xid` slice to `u32`, falling back to `DEFAULT_XID`.
fn parse_xid(raw: Option<&[u8]>) -> u32 {
    let Some(bytes) = raw else {
        return DEFAULT_XID;
    };
    if bytes.is_empty() || bytes.len() > 4 {
        return DEFAULT_XID;
    }
    let mut buf = [0u8; 4];
    let start = 4 - bytes.len();
    if let Some(dst) = buf.get_mut(start..) {
        dst.copy_from_slice(bytes);
    }
    u32::from_be_bytes(buf)
}

/// Builds a `glustermgmt` wire payload from `spec` and `payload_bytes`.
pub fn build_glustermgmt_payload(
    _ctx: &WireContext<'_>,
    spec: &GlustermgmtSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let xid = parse_xid(spec.xid.as_deref());
    let prog = spec.prog.unwrap_or(DEFAULT_PROG);
    let vers = spec.vers.unwrap_or(DEFAULT_VERS);
    let proc_num = spec.proc.unwrap_or(DEFAULT_PROC);
    let default_args = DEFAULT_BODY.get(44..).unwrap_or(&[]);
    let args = spec.argshex.as_deref().unwrap_or(default_args);
    let mut combined = Vec::new();
    let call_body: &[u8] = if payload_bytes.is_empty() {
        args
    } else {
        combined.reserve(args.len() + payload_bytes.len());
        combined.extend_from_slice(args);
        combined.extend_from_slice(payload_bytes);
        &combined
    };

    let mut out = build_onc_rpc_v2_call(xid, prog, vers, proc_num, call_body, TCP_RM);
    if let Some(mt) = spec.msgtype
        && mt != 0
        && let Some(slot) = out.get_mut(HDR_OFF + 4..HDR_OFF + 8)
    {
        slot.copy_from_slice(&mt.to_be_bytes());
    }
    if let Some(rv) = spec.rpcvers
        && rv != 2
        && let Some(slot) = out.get_mut(HDR_OFF + 8..HDR_OFF + 12)
    {
        slot.copy_from_slice(&rv.to_be_bytes());
    }
    if let Some(cf) = spec.credflavor
        && cf != 0
        && let Some(slot) = out.get_mut(HDR_OFF + 24..HDR_OFF + 28)
    {
        slot.copy_from_slice(&cf.to_be_bytes());
    }
    out
}

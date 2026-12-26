//! Microsoft DirectPlay 8 Protocol (`dpnet`) Layer 7 wire payload builder.
//!
//! Standard: Microsoft DirectPlay 8 Networking Protocol (UDP 6073).

use alloc::vec::Vec;

use crate::ast::DpnetSpec;
use crate::builders::WireContext;

/// Default 16-byte zero application GUID.
pub(crate) const DEFAULT_APPGUID: &[u8] = &[0x00; 16];

/// Builds a `dpnet` wire payload from `spec` and `payload_bytes`.
pub fn build_dpnet_payload(
    _ctx: &WireContext<'_>,
    spec: &DpnetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut guid = [0u8; 16];
    let gsrc = spec.appguid.as_deref().unwrap_or(DEFAULT_APPGUID);
    let glen = gsrc.len().min(16);
    if let Some(s) = gsrc.get(..glen)
        && let Some(d) = guid.get_mut(..glen)
    {
        d.copy_from_slice(s);
    }
    let has_tail = spec.seqno.is_some() || spec.nrseq.is_some() || spec.data.is_some();
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut out =
        Vec::with_capacity(20 + if has_tail { 2 + data.len() } else { 0 } + payload_bytes.len());
    out.push(spec.lead.unwrap_or(0));
    out.push(spec.cmd.unwrap_or(2));
    out.push(spec.msgtype.unwrap_or(0));
    out.push(spec.flags.unwrap_or(0));
    out.extend_from_slice(&guid);
    if has_tail {
        out.push(spec.seqno.unwrap_or(0));
        out.push(spec.nrseq.unwrap_or(0));
        out.extend_from_slice(data);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

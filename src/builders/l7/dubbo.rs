//! Apache Dubbo Binary RPC (`dubbo`) Layer 7 wire payload builder.
//!
//! Standard: Apache Dubbo Protocol Spec (<https://dubbo.apache.org/en/overview/mannual/java-sdk/reference-manual/protocol/dubbo/overview/>).

use alloc::vec::Vec;

use crate::ast::DubboSpec;
use crate::builders::WireContext;

/// Default JSON body bytes (`"{}"`).
pub(crate) const DEFAULT_RPC_BODY: &[u8] = &[0x7B, 0x7D];

/// Builds a `dubbo` wire payload from `spec` and `payload_bytes`.
pub fn build_dubbo_payload(
    _ctx: &WireContext<'_>,
    spec: &DubboSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or(0xDABB);
    let flags = (u8::from(spec.reqflag.unwrap_or(true)) << 7)
        | (u8::from(spec.twoway.unwrap_or(true)) << 6)
        | (u8::from(spec.evflag.unwrap_or(false)) << 5)
        | (spec.serialid.unwrap_or(2) & 0x1F);
    let status = spec.status.unwrap_or(0);
    let reqid = spec.reqid.unwrap_or(1);
    let body = spec.body.as_deref().unwrap_or(DEFAULT_RPC_BODY);
    let blen = u32::try_from(body.len()).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.extend_from_slice(&magic.to_be_bytes());
    out.push(flags);
    out.push(status);
    out.extend_from_slice(&reqid.to_be_bytes());
    out.extend_from_slice(&blen.to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

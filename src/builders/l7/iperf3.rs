//! ESnet iPerf3 (`iperf3`) wire payload builder.
//!
//! Standard: ESnet iPerf3 Protocol.

use crate::ast::Iperf3Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `iperf3` wire payload from `spec` and `payload_bytes`.
pub fn build_iperf3_payload(
    _ctx: &WireContext<'_>,
    spec: &Iperf3Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut state: Option<u8> = spec.state;
    if spec.teststart {
        state = Some(1);
    }
    if spec.testrunning {
        state = Some(2);
    }
    if spec.testend {
        state = Some(4);
    }
    if spec.paramexchg {
        state = Some(9);
    }
    if spec.createstrm {
        state = Some(10);
    }
    if spec.exchgresults {
        state = Some(13);
    }
    if spec.displayres {
        state = Some(14);
    }
    if spec.iperfdone {
        state = Some(16);
    }

    let mut body = Vec::with_capacity(40 + payload_bytes.len());
    if let Some(st) = state {
        body.push(st);
    } else {
        let cookie = spec
            .cookie
            .unwrap_or("012345678901234567890123456789012345");
        let take = cookie.len().min(36);
        body.extend_from_slice(&cookie.as_bytes()[..take]);
        body.resize(36, 0);
        body.push(0);
    }
    if let Some(jp) = spec.jsonparams {
        body.extend_from_slice(&(jp.len() as u32).to_be_bytes());
        body.extend_from_slice(jp.as_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

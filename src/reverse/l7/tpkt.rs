//! RFC 1006 TPKT ISO-on-TCP Header (`tpkt`) reverse decompiler.
//!
//! Standard: RFC 1006.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, parse_tpkt_cotp_dt, push_bytes_if};

/// Attempts to dissect a `tpkt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tpkt(payload: &[u8]) -> Option<ProtocolDissection> {
    if super::rgoose::dissect_rgoose(TransportProto::Tcp, 102, 102, payload).is_some()
        || super::s7comm::dissect_s7comm(TransportProto::Tcp, 102, 102, payload).is_some()
        || super::s7commplus::dissect_s7commplus(TransportProto::Tcp, 102, 102, payload).is_some()
        || super::mms::dissect_mms(TransportProto::Tcp, 102, 102, payload).is_some()
        || super::h1::dissect_h1(payload).is_some()
    {
        return None;
    }
    let inner = parse_tpkt_cotp_dt(payload)?;
    let total = usize::from(c_be_u16(payload, 2)?);
    let mut tokens = String::from("tpkt");
    push_bytes_if(&mut tokens, "apduhex", inner, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Tpkt,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

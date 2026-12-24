//! Dispatch table for stream-carried (TCP/UDP/SCTP) Layer 3 control and encapsulation protocols.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Synthesizes payload bytes for transport-carried Layer 3 protocols handled by this shard.
pub(crate) fn build_ext_l3_stream(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<Vec<u8>> {
    match stmt.protocol {
        Protocol::Ancp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ancp(spec)) => {
                super::ancp::build_ancp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ancp::build_ancp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dhcpfo => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dhcpfo(spec)) => {
                super::dhcpfo::build_dhcpfo_payload(ctx, spec, payload_bytes)
            }
            _ => super::dhcpfo::build_dhcpfo_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dlep => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dlep(spec)) => {
                super::dlep::build_dlep_payload(ctx, spec, payload_bytes)
            }
            _ => super::dlep::build_dlep_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lisptcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lisptcp(spec)) => {
                super::lisptcp::build_lisptcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lisptcp::build_lisptcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msdp(spec)) => {
                super::msdp::build_msdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::msdp::build_msdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Stt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Stt(spec)) => {
                super::stt::build_stt_payload(ctx, spec, payload_bytes)
            }
            _ => super::stt::build_stt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tcpencap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tcpencap(spec)) => {
                super::tcpencap::build_tcpencap_payload(ctx, spec, payload_bytes)
            }
            _ => super::tcpencap::build_tcpencap_payload(ctx, &Default::default(), payload_bytes),
        }),
        _ => None,
    }
}

//! Simple Network Management Protocol v1 (`snmp1`, RFC 1157) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the bounded, zero-dependency ASN.1 Basic Encoding Rules (BER) reverse
//! dissector for RFC 1157 `snmp1` messages carried over UDP ports `161`, `162`, `10161`, and
//! `10162`. It decodes `Trap-PDU` (`enterprise`, `agentip`, `gentrap`, `spectrap`, `sysuptime`),
//! `GetRequest-PDU`, `GetNextRequest-PDU`, `GetResponse-PDU`, and `SetRequest-PDU` structures
//! along with all SMIv1 (RFC 1155) `VarBind` value types (`int`, `string`, `oidval`, `ipval`,
//! `counter32`, `gauge32`, `timeticks`, `null`) and provides shared ASN.1 formatting helpers for
//! `snmp2` and `snmp3`.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::snmp::ber::{
    SmiV1Value, SnmpV1Pdu, SnmpV1Pdus, SnmpV1VarBind, decode_snmp1_message_with_remainder,
};
use crate::reverse::{ProtocolDissection, ipv4_at, ipv6_at, push_if};

use super::{is_printable_ascii_str, push_str_if, quote_raw_str};

/// Formats an ASN.1 `OCTET STRING` VarBind value body as `string "..."` or IPv6 `ipval <v6>`.
pub(crate) fn format_octet_vb_body(bytes: &[u8]) -> Option<String> {
    if let Some(s) = is_printable_ascii_str(bytes) {
        Some(format!("string \"{}\"", quote_raw_str(s)))
    } else if bytes.len() == 16 {
        Some(format!("ipval {}", ipv6_at(bytes, 0)))
    } else {
        None
    }
}

/// Dissects an RFC 1157 `snmp1` ASN.1 BER payload.
pub(crate) fn dissect_snmp1(
    payload: &[u8],
    transport: TransportProto,
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    let (msg, rem) = decode_snmp1_message_with_remainder(payload).ok()?;
    if msg.version != 0 {
        return None;
    }

    let community = core::str::from_utf8(&msg.community).ok()?;
    let mut tokens = String::from("snmp1");

    match &msg.data {
        SnmpV1Pdus::Trap(trap) => {
            tokens.push_str(" trap");
            push_str_if(&mut tokens, "community", community, "public");

            let ent = trap.enterprise.to_dotted();
            let gen_trap = u32::try_from(trap.generic_trap).unwrap_or(6);
            let spec_trap = u32::try_from(trap.specific_trap).unwrap_or(1);
            push_if(&mut tokens, "enterprise", ent.as_str(), "1.3.6.1.4.1");

            let agent_v4 = Ipv4Addr::from(trap.agent_addr);
            let default_agent_v4 = match src_ip {
                Some(IpAddr::V4(v4)) if !is_ipv6 => v4,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            if agent_v4 != default_agent_v4 {
                let _ = write!(tokens, " agentip {agent_v4}");
            }

            let auto_gen = ent
                .strip_prefix("1.3.6.1.6.3.1.1.5.")
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&n| (1..=6).contains(&n))
                .map_or(6, |n| n - 1);
            push_if(&mut tokens, "gentrap", gen_trap, auto_gen);
            push_if(
                &mut tokens,
                "spectrap",
                spec_trap,
                u32::from(!(0..=5).contains(&gen_trap)),
            );
            push_if(&mut tokens, "sysuptime", trap.time_stamp, 0);
            for vb in &trap.variable_bindings {
                let _ = write!(tokens, " {}", format_v1_varbind(vb)?);
            }
        }
        SnmpV1Pdus::GetRequest(g) => append_v1_pdu_fields(&mut tokens, " get", community, g)?,
        SnmpV1Pdus::GetNextRequest(gn) => {
            append_v1_pdu_fields(&mut tokens, " getnext", community, gn)?
        }
        SnmpV1Pdus::GetResponse(r) => append_v1_pdu_fields(&mut tokens, " response", community, r)?,
        SnmpV1Pdus::SetRequest(s) => append_v1_pdu_fields(&mut tokens, " set", community, s)?,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Snmp1,
        tokens,
        residual_payload: rem.to_vec(),
        explicit_transport: (transport != TransportProto::Udp).then_some(transport),
    })
}

/// Appends SNMPv1 non-trap PDU fields (`community`, `reqid`, `oid` / `varbind`) to `tokens`.
fn append_v1_pdu_fields(
    tokens: &mut String,
    pdu_kw: &str,
    community: &str,
    pdu: &SnmpV1Pdu,
) -> Option<()> {
    tokens.push_str(pdu_kw);
    push_str_if(tokens, "community", community, "public");
    push_if(tokens, "reqid", u32::try_from(pdu.request_id).ok()?, 1);
    let vbs = &pdu.variable_bindings;
    if vbs.len() == 1 && matches!(vbs[0].value, SmiV1Value::Null) {
        let _ = write!(tokens, " oid {}", vbs[0].name.to_dotted());
    } else {
        for vb in vbs {
            let _ = write!(tokens, " {}", format_v1_varbind(vb)?);
        }
    }
    Some(())
}

/// Formats a single SMIv1 `VarBind` into canonical `.frasm` `varbind <oid> <type> [val]` syntax.
fn format_v1_varbind(vb: &SnmpV1VarBind) -> Option<String> {
    let body = match &vb.value {
        SmiV1Value::Null => String::from("null"),
        SmiV1Value::Integer(n) => format!("int {}", i32::try_from(*n).ok()?),
        SmiV1Value::ObjectId(o) => format!("oidval {}", o.to_dotted()),
        SmiV1Value::OctetString(s) => format_octet_vb_body(s)?,
        SmiV1Value::TimeTicks(t) => format!("timeticks {t}"),
        SmiV1Value::Counter32(c) => format!("counter32 {c}"),
        SmiV1Value::Gauge32(g) => format!("gauge32 {g}"),
        SmiV1Value::IpAddress(b) => format!("ipval {}", ipv4_at(b, 0)),
        SmiV1Value::Opaque(_) => return None,
    };
    Some(format!("varbind {} {body}", vb.name.to_dotted()))
}

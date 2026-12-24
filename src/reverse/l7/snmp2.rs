//! Simple Network Management Protocol v2c (`snmp2`, RFC 3416) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the bounded, zero-dependency ASN.1 Basic Encoding Rules (BER) reverse
//! dissector for RFC 3416 and RFC 1901 community-based `snmp2` (SNMPv2c) messages carried over
//! UDP ports `161`, `162`, `10161`, and `10162`. It decodes `SNMPv2-Trap`, `InformRequest`,
//! `GetRequest`, `GetNextRequest`, `GetBulkRequest` (`nonrepeaters`, `maxrepetitions`),
//! `Response`, and `SetRequest` PDUs along with SMIv2 (RFC 2578) `VarBind` values (`counter64`,
//! `counter32`, `gauge32`, `timeticks`, `int`, `string`, `oidval`, `ipval`, `null`) and exports
//! shared SMIv2 PDU formatting routines consumed by [`super::snmp3`].

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::snmp::ber::{
    SmiV2Value, SnmpV2Pdu, SnmpV2Pdus, SnmpV2VarBind, SnmpV2VarBindValue,
    decode_snmp2_message_with_remainder,
};
use crate::reverse::{ProtocolDissection, ipv4_at, push_if};

use super::push_str_if;
use super::snmp1::format_octet_vb_body;

/// Dissects an RFC 3416 `snmp2` (SNMPv2c) ASN.1 BER payload.
pub(crate) fn dissect_snmp2(
    payload: &[u8],
    transport: TransportProto,
) -> Option<ProtocolDissection> {
    let (msg, rem) = decode_snmp2_message_with_remainder(payload).ok()?;
    if msg.version != 1 {
        return None;
    }

    let community = core::str::from_utf8(&msg.community).ok()?;
    let mut tokens = format!("snmp2 {}", v2_pdu_keyword(&msg.data));
    push_str_if(&mut tokens, "community", community, "public");
    append_v2_pdu_body_tokens(&mut tokens, &msg.data)?;
    Some(ProtocolDissection {
        protocol: Protocol::Snmp2,
        tokens,
        residual_payload: rem.to_vec(),
        explicit_transport: (transport != TransportProto::Udp).then_some(transport),
    })
}

/// Maps an SNMPv2/v3 [`SnmpV2Pdus`] variant to its lowercase `.frasm` PDU keyword.
pub(crate) const fn v2_pdu_keyword(pdus: &SnmpV2Pdus) -> &'static str {
    match pdus {
        SnmpV2Pdus::Trap(_) => "trap",
        SnmpV2Pdus::InformRequest(_) => "inform",
        SnmpV2Pdus::GetRequest(_) => "get",
        SnmpV2Pdus::GetNextRequest(_) => "getnext",
        SnmpV2Pdus::GetBulkRequest(_) => "getbulk",
        SnmpV2Pdus::Response(_) => "response",
        SnmpV2Pdus::SetRequest(_) => "set",
        SnmpV2Pdus::Report(_) => "report",
    }
}

/// Appends SNMPv2/v3 PDU parameters (`reqid`, `nonrepeaters`, `maxrepetitions`, `sysuptime`, `oid`, `varbind`).
pub(crate) fn append_v2_pdu_body_tokens(tokens: &mut String, pdus: &SnmpV2Pdus) -> Option<()> {
    match pdus {
        SnmpV2Pdus::Trap(t) | SnmpV2Pdus::InformRequest(t) => append_v2_notification_vbs(tokens, t),
        SnmpV2Pdus::GetRequest(p)
        | SnmpV2Pdus::GetNextRequest(p)
        | SnmpV2Pdus::Response(p)
        | SnmpV2Pdus::SetRequest(p) => {
            push_if(tokens, "reqid", p.request_id.cast_unsigned(), 1);
            append_v2_vb_list(tokens, &p.variable_bindings)
        }
        SnmpV2Pdus::GetBulkRequest(bulk) => {
            push_if(tokens, "reqid", bulk.request_id.cast_unsigned(), 1);
            push_if(tokens, "nonrepeaters", bulk.non_repeaters, 0);
            push_if(tokens, "maxrepetitions", bulk.max_repetitions, 10);
            append_v2_vb_list(tokens, &bulk.variable_bindings)
        }
        SnmpV2Pdus::Report(rep) => {
            push_if(tokens, "reqid", rep.request_id.cast_unsigned(), 1);
            append_v2_report_vbs(tokens, &rep.variable_bindings)
        }
    }
}

/// Strips prepended RFC 3416 `sysUpTime.0` and `snmpTrapOID.0` bindings into `sysuptime` and `oid` modifiers.
fn append_v2_notification_vbs(tokens: &mut String, pdu: &SnmpV2Pdu) -> Option<()> {
    push_if(tokens, "reqid", pdu.request_id.cast_unsigned(), 1);
    let vbs = &pdu.variable_bindings;
    let mut start_idx = 0;

    if vbs.len() >= 2
        && vbs[0].name.to_dotted() == "1.3.6.1.2.1.1.3.0"
        && vbs[1].name.to_dotted() == "1.3.6.1.6.3.1.1.4.1.0"
        && let (
            SnmpV2VarBindValue::Value(SmiV2Value::TimeTicks(t)),
            SnmpV2VarBindValue::Value(SmiV2Value::ObjectId(oid)),
        ) = (&vbs[0].value, &vbs[1].value)
    {
        push_if(
            tokens,
            "oid",
            oid.to_dotted().as_str(),
            "1.3.6.1.6.3.1.1.5.3",
        );
        push_if(tokens, "sysuptime", *t, 0);
        start_idx = 2;
    }

    for vb in &vbs[start_idx..] {
        let _ = write!(tokens, " {}", format_v2_varbind(vb)?);
    }
    Some(())
}

/// Appends `oid <oid>` for a single `Unspecified` VarBind or `varbind ...` entries otherwise.
fn append_v2_vb_list(tokens: &mut String, vbs: &[SnmpV2VarBind]) -> Option<()> {
    if vbs.len() == 1 && matches!(vbs[0].value, SnmpV2VarBindValue::Unspecified) {
        let _ = write!(tokens, " oid {}", vbs[0].name.to_dotted());
    } else {
        for vb in vbs {
            let _ = write!(tokens, " {}", format_v2_varbind(vb)?);
        }
    }
    Some(())
}

/// Elides the default RFC 3414 `usmStatsUnknownEngineIDs.0` (`Counter32(1)`) VarBind on `Report` PDUs.
fn append_v2_report_vbs(tokens: &mut String, vbs: &[SnmpV2VarBind]) -> Option<()> {
    if vbs.len() == 1
        && let SnmpV2VarBindValue::Value(SmiV2Value::Counter32(1)) = &vbs[0].value
    {
        let oid = vbs[0].name.to_dotted();
        if oid != "1.3.6.1.6.3.15.1.1.4.0" {
            let _ = write!(tokens, " oid {oid}");
        }
        return Some(());
    }
    append_v2_vb_list(tokens, vbs)
}

/// Formats a single SMIv2 `VarBind` into canonical `.frasm` `varbind <oid> <type> [val]` syntax.
fn format_v2_varbind(vb: &SnmpV2VarBind) -> Option<String> {
    let body = match &vb.value {
        SnmpV2VarBindValue::Unspecified => String::from("null"),
        SnmpV2VarBindValue::Value(SmiV2Value::Integer(n)) => {
            format!("int {}", i32::try_from(*n).ok()?)
        }
        SnmpV2VarBindValue::Value(SmiV2Value::ObjectId(o)) => format!("oidval {}", o.to_dotted()),
        SnmpV2VarBindValue::Value(SmiV2Value::OctetString(s)) => format_octet_vb_body(s)?,
        SnmpV2VarBindValue::Value(SmiV2Value::TimeTicks(t)) => format!("timeticks {t}"),
        SnmpV2VarBindValue::Value(SmiV2Value::Counter32(c)) => format!("counter32 {c}"),
        SnmpV2VarBindValue::Value(SmiV2Value::Gauge32(g)) => format!("gauge32 {g}"),
        SnmpV2VarBindValue::Value(SmiV2Value::Counter64(c)) => format!("counter64 {c}"),
        SnmpV2VarBindValue::Value(SmiV2Value::IpAddress(b)) => format!("ipval {}", ipv4_at(b, 0)),
        SnmpV2VarBindValue::NoSuchObject
        | SnmpV2VarBindValue::NoSuchInstance
        | SnmpV2VarBindValue::EndOfMibView
        | SnmpV2VarBindValue::Value(SmiV2Value::Opaque(_)) => return None,
    };
    Some(format!("varbind {} {body}", vb.name.to_dotted()))
}

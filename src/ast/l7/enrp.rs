//! Endpoint Handlespace Redundancy Protocol (`enrp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5353 (RSerPool ENRP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Endpoint Handlespace Redundancy Protocol (`enrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnrpSpec {
    /// ENRP message type ('1'=Presence, '2'=HandleTableReq, '3'=HandleTableRsp, 'enrp.message_type'). (`msgtype`, range/enum: `1..=10`).
    pub msgtype: Option<u8>,
    /// ENRP message flags ('enrp.message_flags'). (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// R-bit reply required flag ('enrp.r_bit'). (`replyreq`, range/enum: `bool`).
    pub replyreq: Option<bool>,
    /// Sender server ID ('enrp.sender_servers_id'). (`senderid`, range/enum: `0..=0xffffffff`).
    pub senderid: Option<u32>,
    /// Receiver server ID ('enrp.receiver_servers_id'). (`receiverid`, range/enum: `0..=0xffffffff`).
    pub receiverid: Option<u32>,
    /// Optional TLV parameter type ('enrp.parameter_type'). (`paramtype`, range/enum: `0..=65535`).
    pub paramtype: Option<u16>,
    /// Optional IPv4 address TLV ('enrp.ipv4_address'). (`ipv4addr`, range/enum: `IPv4`).
    pub ipv4addr: Option<IpAddr>,
    /// Optional transport address port TLV. (`transportport`, range/enum: `0..=65535`).
    pub transportport: Option<u16>,
    /// Optional transport use ('0'=DataOnly, '1'=DataPlusControl). (`transportuse`, range/enum: `0..=65535`).
    pub transportuse: Option<u16>,
    /// Optional error cause code ('enrp.cause_code'). (`causecode`, range/enum: `0..=65535`).
    pub causecode: Option<u16>,
    /// Optional error cause payload ('enrp.cause_info'). (`causeinfo`, range/enum: `bytes`).
    pub causeinfo: Option<Vec<u8>>,
}

impl<'a> EnrpSpec {
    /// Applies a single parsed `enrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("replyreq", FieldVal::Bool(v)) => self.replyreq = Some(*v),
            ("replyreq", FieldVal::Flag) => self.replyreq = Some(true),
            ("senderid", FieldVal::U64(v)) => {
                self.senderid = Some(u32::try_from(*v).map_err(|_| "senderid out of range")?)
            }
            ("receiverid", FieldVal::U64(v)) => {
                self.receiverid = Some(u32::try_from(*v).map_err(|_| "receiverid out of range")?)
            }
            ("paramtype", FieldVal::U64(v)) => {
                self.paramtype = Some(u16::try_from(*v).map_err(|_| "paramtype out of range")?)
            }
            ("ipv4addr", FieldVal::Ip(v)) => self.ipv4addr = Some(*v),
            ("transportport", FieldVal::U64(v)) => {
                self.transportport =
                    Some(u16::try_from(*v).map_err(|_| "transportport out of range")?)
            }
            ("transportuse", FieldVal::U64(v)) => {
                self.transportuse =
                    Some(u16::try_from(*v).map_err(|_| "transportuse out of range")?)
            }
            ("causecode", FieldVal::U64(v)) => {
                self.causecode = Some(u16::try_from(*v).map_err(|_| "causecode out of range")?)
            }
            ("causeinfo", FieldVal::Bytes(v)) => self.causeinfo = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

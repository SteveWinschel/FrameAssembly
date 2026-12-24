//! Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3561. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AodvSpec {
    /// Type (1=RREQ, 2=RREP, 3=RERR, 4=RREP-ACK) (`msgtype`, range/enum: `1..4`).
    pub msgtype: Option<u8>,
    /// Shorthand for RREQ (1) (`rreq`, range/enum: `bool`).
    pub rreq: Option<bool>,
    /// Shorthand for RREP (2) (`rrep`, range/enum: `bool`).
    pub rrep: Option<bool>,
    /// Shorthand for RERR (3) (`rerr`, range/enum: `bool`).
    pub rerr: Option<bool>,
    /// Shorthand for RREP-ACK (4) (`rrepack`, range/enum: `bool`).
    pub rrepack: Option<bool>,
    /// J/R/G/D/U flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Hop count (`hopcount`, range/enum: `0..255`).
    pub hopcount: Option<u8>,
    /// RREQ ID (`rreqid`, range/enum: `0..4294967295`).
    pub rreqid: Option<u32>,
    /// Destination IP address (`dstip`, range/enum: `IPv4`).
    pub dstip: Option<IpAddr>,
    /// Destination sequence number (`dstseq`, range/enum: `0..4294967295`).
    pub dstseq: Option<u32>,
    /// Originator IP address (`origip`, range/enum: `IPv4`).
    pub origip: Option<IpAddr>,
    /// Originator sequence number (`origseq`, range/enum: `0..4294967295`).
    pub origseq: Option<u32>,
    /// RREP lifetime (ms) (`lifetime`, range/enum: `0..4294967295`).
    pub lifetime: Option<u32>,
}

impl<'a> AodvSpec {
    /// Applies a single parsed `aodv` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("rreq", FieldVal::Bool(v)) => self.rreq = Some(*v),
            ("rreq", FieldVal::Flag) => self.rreq = Some(true),
            ("rrep", FieldVal::Bool(v)) => self.rrep = Some(*v),
            ("rrep", FieldVal::Flag) => self.rrep = Some(true),
            ("rerr", FieldVal::Bool(v)) => self.rerr = Some(*v),
            ("rerr", FieldVal::Flag) => self.rerr = Some(true),
            ("rrepack", FieldVal::Bool(v)) => self.rrepack = Some(*v),
            ("rrepack", FieldVal::Flag) => self.rrepack = Some(true),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?)
            }
            ("rreqid", FieldVal::U64(v)) => {
                self.rreqid = Some(u32::try_from(*v).map_err(|_| "rreqid out of range")?)
            }
            ("dstip", FieldVal::Ip(v)) => self.dstip = Some(*v),
            ("dstseq", FieldVal::U64(v)) => {
                self.dstseq = Some(u32::try_from(*v).map_err(|_| "dstseq out of range")?)
            }
            ("origip", FieldVal::Ip(v)) => self.origip = Some(*v),
            ("origseq", FieldVal::U64(v)) => {
                self.origseq = Some(u32::try_from(*v).map_err(|_| "origseq out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u32::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

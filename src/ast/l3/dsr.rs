//! Dynamic Source Routing (DSR) (`dsr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4728. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Dynamic Source Routing (DSR) (`dsr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsrSpec {
    /// Next Header (59 = No Next) (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// F (Flow State) bit (`flowstate`, range/enum: `bool`).
    pub flowstate: Option<bool>,
    /// DSR options payload length (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u16>,
    /// Option type (1=PadN, 2=RREQ, 3=RREP, 4=RERR, 5=AckReq, 96=SourceRoute) (`opttype`, range/enum: `0..255`).
    pub opttype: Option<u8>,
    /// Shorthand for Route Request (2) (`rreq`, range/enum: `bool`).
    pub rreq: Option<bool>,
    /// Shorthand for Route Reply (3) (`rrep`, range/enum: `bool`).
    pub rrep: Option<bool>,
    /// Shorthand for Route Error (4) (`rerr`, range/enum: `bool`).
    pub rerr: Option<bool>,
    /// Shorthand for Ack Request (5) (`ackreq`, range/enum: `bool`).
    pub ackreq: Option<bool>,
    /// Shorthand for Source Route (96) (`srcrt`, range/enum: `bool`).
    pub srcrt: Option<bool>,
    /// RREQ identification (`reqid`, range/enum: `0..65535`).
    pub reqid: Option<u16>,
    /// RREQ target IP address (`targetip`, range/enum: `IPv4`).
    pub targetip: Option<IpAddr>,
    /// Source Route salvage count (`salvage`, range/enum: `0..15`).
    pub salvage: Option<u8>,
    /// Source Route segments left (`segleft`, range/enum: `0..15`).
    pub segleft: Option<u8>,
}

impl<'a> DsrSpec {
    /// Applies a single parsed `dsr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("flowstate", FieldVal::Bool(v)) => self.flowstate = Some(*v),
            ("flowstate", FieldVal::Flag) => self.flowstate = Some(true),
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("opttype", FieldVal::U64(v)) => {
                self.opttype = Some(u8::try_from(*v).map_err(|_| "opttype out of range")?)
            }
            ("rreq", FieldVal::Bool(v)) => self.rreq = Some(*v),
            ("rreq", FieldVal::Flag) => self.rreq = Some(true),
            ("rrep", FieldVal::Bool(v)) => self.rrep = Some(*v),
            ("rrep", FieldVal::Flag) => self.rrep = Some(true),
            ("rerr", FieldVal::Bool(v)) => self.rerr = Some(*v),
            ("rerr", FieldVal::Flag) => self.rerr = Some(true),
            ("ackreq", FieldVal::Bool(v)) => self.ackreq = Some(*v),
            ("ackreq", FieldVal::Flag) => self.ackreq = Some(true),
            ("srcrt", FieldVal::Bool(v)) => self.srcrt = Some(*v),
            ("srcrt", FieldVal::Flag) => self.srcrt = Some(true),
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u16::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("targetip", FieldVal::Ip(v)) => self.targetip = Some(*v),
            ("salvage", FieldVal::U64(v)) => {
                self.salvage = Some(u8::try_from(*v).map_err(|_| "salvage out of range")?)
            }
            ("segleft", FieldVal::U64(v)) => {
                self.segleft = Some(u8::try_from(*v).map_err(|_| "segleft out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

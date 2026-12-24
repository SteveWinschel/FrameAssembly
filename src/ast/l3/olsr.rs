//! Optimized Link State Routing Protocol (OLSR) (`olsr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3626. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Optimized Link State Routing Protocol (OLSR) (`olsr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OlsrSpec {
    /// Total OLSR packet length (`pktlen`, range/enum: `16..65535`).
    pub pktlen: Option<u16>,
    /// Packet sequence number (`pktseq`, range/enum: `0..65535`).
    pub pktseq: Option<u16>,
    /// Message type (1=HELLO, 2=TC, 3=MID, 4=HNA) (`msgtype`, range/enum: `1..4`).
    pub msgtype: Option<u8>,
    /// Shorthand for HELLO (1) (`hello`, range/enum: `bool`).
    pub hello: Option<bool>,
    /// Shorthand for TC (2) (`tcmsg`, range/enum: `bool`).
    pub tcmsg: Option<bool>,
    /// Shorthand for MID (3) (`mid`, range/enum: `bool`).
    pub mid: Option<bool>,
    /// Shorthand for HNA (4) (`hna`, range/enum: `bool`).
    pub hna: Option<bool>,
    /// Encoded validity time (`vtime`, range/enum: `0..255`).
    pub vtime: Option<u8>,
    /// Message size (`msgsize`, range/enum: `12..65535`).
    pub msgsize: Option<u16>,
    /// Originator IP address (`origaddr`, range/enum: `IPv4`).
    pub origaddr: Option<IpAddr>,
    /// OLSR message TTL (`hopttl`, range/enum: `0..255`).
    pub hopttl: Option<u8>,
    /// OLSR hop count (`hopcount`, range/enum: `0..255`).
    pub hopcount: Option<u8>,
    /// Message sequence number (`msgseq`, range/enum: `0..65535`).
    pub msgseq: Option<u16>,
}

impl<'a> OlsrSpec {
    /// Applies a single parsed `olsr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?)
            }
            ("pktseq", FieldVal::U64(v)) => {
                self.pktseq = Some(u16::try_from(*v).map_err(|_| "pktseq out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("hello", FieldVal::Bool(v)) => self.hello = Some(*v),
            ("hello", FieldVal::Flag) => self.hello = Some(true),
            ("tcmsg", FieldVal::Bool(v)) => self.tcmsg = Some(*v),
            ("tcmsg", FieldVal::Flag) => self.tcmsg = Some(true),
            ("mid", FieldVal::Bool(v)) => self.mid = Some(*v),
            ("mid", FieldVal::Flag) => self.mid = Some(true),
            ("hna", FieldVal::Bool(v)) => self.hna = Some(*v),
            ("hna", FieldVal::Flag) => self.hna = Some(true),
            ("vtime", FieldVal::U64(v)) => {
                self.vtime = Some(u8::try_from(*v).map_err(|_| "vtime out of range")?)
            }
            ("msgsize", FieldVal::U64(v)) => {
                self.msgsize = Some(u16::try_from(*v).map_err(|_| "msgsize out of range")?)
            }
            ("origaddr", FieldVal::Ip(v)) => self.origaddr = Some(*v),
            ("hopttl", FieldVal::U64(v)) => {
                self.hopttl = Some(u8::try_from(*v).map_err(|_| "hopttl out of range")?)
            }
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?)
            }
            ("msgseq", FieldVal::U64(v)) => {
                self.msgseq = Some(u16::try_from(*v).map_err(|_| "msgseq out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

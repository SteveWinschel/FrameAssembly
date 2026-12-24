//! DHCP Failover Protocol (`dhcpfo`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-dhc-failover-12 (IANA TCP 647). Layer: `L3` (`L3Tcp`).

use crate::ast::field_bag::FieldVal;

/// DHCP Failover Protocol (`dhcpfo`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DhcpfoSpec {
    /// Message length (`length`, range/enum: `12..65535`).
    pub length: Option<u16>,
    /// Type (1=POOLREQ, 2=POOLRESP, 3=BNDUPD, 4=BNDACK, 5=CONNECT, 6=CONNECTACK, 10=STATE) (`msgtype`, range/enum: `1..12`).
    pub msgtype: Option<u8>,
    /// Shorthand for POOLREQ (1) (`poolreq`, range/enum: `bool`).
    pub poolreq: Option<bool>,
    /// Shorthand for BNDUPD (3) (`bndupd`, range/enum: `bool`).
    pub bndupd: Option<bool>,
    /// Shorthand for BNDACK (4) (`bndack`, range/enum: `bool`).
    pub bndack: Option<bool>,
    /// Shorthand for CONNECT (5) (`connect`, range/enum: `bool`).
    pub connect: Option<bool>,
    /// Shorthand for STATE (10) (`state`, range/enum: `bool`).
    pub state: Option<bool>,
    /// Message offset (header length) (`moff`, range/enum: `12..255`).
    pub moff: Option<u8>,
    /// Unix timestamp (`timeval`, range/enum: `0..4294967295`).
    pub timeval: Option<u32>,
    /// Transaction ID (`xid`, range/enum: `0..4294967295`).
    pub xid: Option<u32>,
    /// Optional MCLT option (seconds) (`mclt`, range/enum: `0..4294967295`).
    pub mclt: Option<u32>,
    /// Optional max-unacked-BNDUPD option (`maxunacked`, range/enum: `0..4294967295`).
    pub maxunacked: Option<u32>,
}

impl<'a> DhcpfoSpec {
    /// Applies a single parsed `dhcpfo` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("poolreq", FieldVal::Bool(v)) => self.poolreq = Some(*v),
            ("poolreq", FieldVal::Flag) => self.poolreq = Some(true),
            ("bndupd", FieldVal::Bool(v)) => self.bndupd = Some(*v),
            ("bndupd", FieldVal::Flag) => self.bndupd = Some(true),
            ("bndack", FieldVal::Bool(v)) => self.bndack = Some(*v),
            ("bndack", FieldVal::Flag) => self.bndack = Some(true),
            ("connect", FieldVal::Bool(v)) => self.connect = Some(*v),
            ("connect", FieldVal::Flag) => self.connect = Some(true),
            ("state", FieldVal::Bool(v)) => self.state = Some(*v),
            ("state", FieldVal::Flag) => self.state = Some(true),
            ("moff", FieldVal::U64(v)) => {
                self.moff = Some(u8::try_from(*v).map_err(|_| "moff out of range")?)
            }
            ("timeval", FieldVal::U64(v)) => {
                self.timeval = Some(u32::try_from(*v).map_err(|_| "timeval out of range")?)
            }
            ("xid", FieldVal::U64(v)) => {
                self.xid = Some(u32::try_from(*v).map_err(|_| "xid out of range")?)
            }
            ("mclt", FieldVal::U64(v)) => {
                self.mclt = Some(u32::try_from(*v).map_err(|_| "mclt out of range")?)
            }
            ("maxunacked", FieldVal::U64(v)) => {
                self.maxunacked = Some(u32::try_from(*v).map_err(|_| "maxunacked out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

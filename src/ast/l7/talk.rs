//! BSD Talk v1 Control Protocol (`talk`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD 4.2 talkd(8) (<https://man.openbsd.org/talkd.8>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// BSD Talk v1 Control Protocol (`talk`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TalkSpec<'a> {
    /// CTL_MSG type (0=LEAVE_INVITE, 1=LOOK_UP, 2=DELETE, 3=ANNOUNCE) (`msgtype`, range/enum: `0..=3`).
    pub msgtype: Option<u8>,
    /// CTL_RESPONSE answer code (`answer`, range/enum: `0..=8`).
    pub answer: Option<u8>,
    /// Message sequence ID (`idnum`, range/enum: `0..2^32-1`).
    pub idnum: Option<u32>,
    /// Client answer socket IPv4 (`ansaddr`, range/enum: `IPv4`).
    pub ansaddr: Option<Ipv4Addr>,
    /// Client control socket IPv4 (`ctladdr`, range/enum: `IPv4`).
    pub ctladdr: Option<Ipv4Addr>,
    /// Caller process ID (`pid`, range/enum: `0..2^32-1`).
    pub pid: Option<u32>,
    /// Local caller username (`luser`, range/enum: `0..9 bytes`).
    pub luser: Option<&'a str>,
    /// Remote callee username (`ruser`, range/enum: `0..9 bytes`).
    pub ruser: Option<&'a str>,
    /// Target tty name (`rtty`, range/enum: `0..16 bytes`).
    pub rtty: Option<&'a str>,
}

impl<'a> TalkSpec<'a> {
    /// Applies a single parsed `talk` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("answer", FieldVal::U64(v)) => {
                self.answer = Some(u8::try_from(*v).map_err(|_| "answer out of range")?);
            }
            ("idnum", FieldVal::U64(v)) => {
                self.idnum = Some(u32::try_from(*v).map_err(|_| "idnum out of range")?);
            }
            ("ansaddr", FieldVal::Ip(IpAddr::V4(v))) => self.ansaddr = Some(*v),
            ("ctladdr", FieldVal::Ip(IpAddr::V4(v))) => self.ctladdr = Some(*v),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u32::try_from(*v).map_err(|_| "pid out of range")?);
            }
            ("luser", FieldVal::Str(v)) => self.luser = Some(*v),
            ("ruser", FieldVal::Str(v)) => self.ruser = Some(*v),
            ("rtty", FieldVal::Str(v)) => self.rtty = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

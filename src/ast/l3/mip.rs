//! Mobile IPv4 Registration (RFC 5944) (`mip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5944. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Mobile IPv4 Registration (RFC 5944) (`mip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MipSpec {
    /// Type (1=RegistrationRequest, 3=RegistrationReply) (`msgtype`, range/enum: `1..3`).
    pub msgtype: Option<u8>,
    /// Shorthand for Registration Request (1) (`regreq`, range/enum: `bool`).
    pub regreq: Option<bool>,
    /// Shorthand for Registration Reply (3) (`regrep`, range/enum: `bool`).
    pub regrep: Option<bool>,
    /// Simultaneous bindings (S) flag (`simult`, range/enum: `bool`).
    pub simult: Option<bool>,
    /// Broadcast datagrams (B) flag (`bcast`, range/enum: `bool`).
    pub bcast: Option<bool>,
    /// Decapsulation by mobile node (D) flag (`decaps`, range/enum: `bool`).
    pub decaps: Option<bool>,
    /// Minimal IP-in-IP (M) flag (`minenc`, range/enum: `bool`).
    pub minenc: Option<bool>,
    /// GRE encapsulation (G) flag (`grebit`, range/enum: `bool`).
    pub grebit: Option<bool>,
    /// Reverse tunneling (T) flag (`revtunnel`, range/enum: `bool`).
    pub revtunnel: Option<bool>,
    /// Registration lifetime (seconds) (`lifetime`, range/enum: `0..65535`).
    pub lifetime: Option<u16>,
    /// Mobile Node Home Address (`homeaddr`, range/enum: `IPv4`).
    pub homeaddr: Option<IpAddr>,
    /// Home Agent IP address (`homeagent`, range/enum: `IPv4`).
    pub homeagent: Option<IpAddr>,
    /// Care-of Address (`careof`, range/enum: `IPv4`).
    pub careof: Option<IpAddr>,
    /// 64-bit replay identification (`ident`, range/enum: `0..2^64-1`).
    pub ident: Option<u64>,
    /// Reply code when msgtype=3 (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
}

impl<'a> MipSpec {
    /// Applies a single parsed `mip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("regreq", FieldVal::Bool(v)) => self.regreq = Some(*v),
            ("regreq", FieldVal::Flag) => self.regreq = Some(true),
            ("regrep", FieldVal::Bool(v)) => self.regrep = Some(*v),
            ("regrep", FieldVal::Flag) => self.regrep = Some(true),
            ("simult", FieldVal::Bool(v)) => self.simult = Some(*v),
            ("simult", FieldVal::Flag) => self.simult = Some(true),
            ("bcast", FieldVal::Bool(v)) => self.bcast = Some(*v),
            ("bcast", FieldVal::Flag) => self.bcast = Some(true),
            ("decaps", FieldVal::Bool(v)) => self.decaps = Some(*v),
            ("decaps", FieldVal::Flag) => self.decaps = Some(true),
            ("minenc", FieldVal::Bool(v)) => self.minenc = Some(*v),
            ("minenc", FieldVal::Flag) => self.minenc = Some(true),
            ("grebit", FieldVal::Bool(v)) => self.grebit = Some(*v),
            ("grebit", FieldVal::Flag) => self.grebit = Some(true),
            ("revtunnel", FieldVal::Bool(v)) => self.revtunnel = Some(*v),
            ("revtunnel", FieldVal::Flag) => self.revtunnel = Some(true),
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u16::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("homeaddr", FieldVal::Ip(v)) => self.homeaddr = Some(*v),
            ("homeagent", FieldVal::Ip(v)) => self.homeagent = Some(*v),
            ("careof", FieldVal::Ip(v)) => self.careof = Some(*v),
            ("ident", FieldVal::U64(v)) => self.ident = Some(*v),
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

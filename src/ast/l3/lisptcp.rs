//! LISP Reliable Transport (TCP) (`lisptcp`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-lisp-pubsub / RFC 9301 LISP Reliable Transport (TCP 4342). Layer: `L3` (`L3Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LISP Reliable Transport (TCP) (`lisptcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LisptcpSpec<'a> {
    /// LISP-TCP message type (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// LISP-TCP message identifier (`msgid`, range/enum: `0..4294967295`).
    pub msgid: Option<u32>,
    /// Instance ID (`iid`, range/enum: `0..16777215`).
    pub iid: Option<u32>,
    /// EID Address Family Identifier (1=IPv4, 2=IPv6) (`eidafi`, range/enum: `1..2`).
    pub eidafi: Option<u16>,
    /// EID prefix length (`eidprefixlen`, range/enum: `0..128`).
    pub eidprefixlen: Option<u8>,
    /// EID prefix address (`eid`, range/enum: `IPv4/IPv6`).
    pub eid: Option<&'a str>,
    /// RLOC address (`rloc`, range/enum: `IPv4/IPv6`).
    pub rloc: Option<&'a str>,
    /// Optional error code (`errcode`, range/enum: `0..255`).
    pub errcode: Option<u8>,
    /// Optional 128-bit xTR-ID (`xtrid`, range/enum: `0..16 bytes`).
    pub xtrid: Option<Vec<u8>>,
    /// Optional 64-bit Site-ID (`siteid`, range/enum: `0..8 bytes`).
    pub siteid: Option<Vec<u8>>,
}

impl<'a> LisptcpSpec<'a> {
    /// Applies a single parsed `lisptcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("iid", FieldVal::U64(v)) => {
                self.iid = Some(u32::try_from(*v).map_err(|_| "iid out of range")?);
            }
            ("eidafi", FieldVal::U64(v)) => {
                self.eidafi = Some(u16::try_from(*v).map_err(|_| "eidafi out of range")?);
            }
            ("eidprefixlen", FieldVal::U64(v)) => {
                self.eidprefixlen =
                    Some(u8::try_from(*v).map_err(|_| "eidprefixlen out of range")?);
            }
            ("eid", FieldVal::Str(v)) => self.eid = Some(*v),
            ("rloc", FieldVal::Str(v)) => self.rloc = Some(*v),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?);
            }
            ("xtrid", FieldVal::Bytes(v)) => self.xtrid = Some(v.clone()),
            ("siteid", FieldVal::Bytes(v)) => self.siteid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

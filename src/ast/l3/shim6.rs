//! Shim6 Level 3 Multihoming Shim Protocol (`shim6`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5533. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Shim6 Level 3 Multihoming Shim Protocol (`shim6`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shim6Spec {
    /// Next Header (59 = No Next Header) (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Header Extension Length in 8-byte units minus 1 (`hdrextlen`, range/enum: `0..255`).
    pub hdrextlen: Option<u8>,
    /// Payload/Control bit (1=Control, 0=Payload) (`pbit`, range/enum: `bool`).
    pub pbit: Option<bool>,
    /// Control type (1=I1, 2=R1, 3=I2, 4=R2, 64=UpdateReq, 66=Keepalive) (`msgtype`, range/enum: `1..68`).
    pub msgtype: Option<u8>,
    /// Shorthand for I1 (`i1`, range/enum: `bool`).
    pub i1: Option<bool>,
    /// Shorthand for R1 (`r1`, range/enum: `bool`).
    pub r1: Option<bool>,
    /// Shorthand for I2 (`i2`, range/enum: `bool`).
    pub i2: Option<bool>,
    /// Shorthand for R2 (`r2`, range/enum: `bool`).
    pub r2: Option<bool>,
    /// Shorthand for Keepalive (66) (`keepalive`, range/enum: `bool`).
    pub keepalive: Option<bool>,
    /// Shim6 checksum field (0 = unchecked) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Initiator/Receiver context tag (`ctag`, range/enum: `0..4294967295`).
    pub ctag: Option<u32>,
    /// Initiator nonce (`nonce`, range/enum: `0..4294967295`).
    pub nonce: Option<u32>,
}

impl<'a> Shim6Spec {
    /// Applies a single parsed `shim6` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("hdrextlen", FieldVal::U64(v)) => {
                self.hdrextlen = Some(u8::try_from(*v).map_err(|_| "hdrextlen out of range")?)
            }
            ("pbit", FieldVal::Bool(v)) => self.pbit = Some(*v),
            ("pbit", FieldVal::Flag) => self.pbit = Some(true),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("i1", FieldVal::Bool(v)) => self.i1 = Some(*v),
            ("i1", FieldVal::Flag) => self.i1 = Some(true),
            ("r1", FieldVal::Bool(v)) => self.r1 = Some(*v),
            ("r1", FieldVal::Flag) => self.r1 = Some(true),
            ("i2", FieldVal::Bool(v)) => self.i2 = Some(*v),
            ("i2", FieldVal::Flag) => self.i2 = Some(true),
            ("r2", FieldVal::Bool(v)) => self.r2 = Some(*v),
            ("r2", FieldVal::Flag) => self.r2 = Some(true),
            ("keepalive", FieldVal::Bool(v)) => self.keepalive = Some(*v),
            ("keepalive", FieldVal::Flag) => self.keepalive = Some(true),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("ctag", FieldVal::U64(v)) => {
                self.ctag = Some(u32::try_from(*v).map_err(|_| "ctag out of range")?)
            }
            ("nonce", FieldVal::U64(v)) => {
                self.nonce = Some(u32::try_from(*v).map_err(|_| "nonce out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

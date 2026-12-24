//! AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-massar-v6ops-ayiya-02 (UDP 5072). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AyiyaSpec {
    /// Identity length exponent (bytes = 2^idlen) (`idlen`, range/enum: `0..15`).
    pub idlen: Option<u8>,
    /// Identity type (0=None, 1=Integer/IPv4, 2=String) (`idtype`, range/enum: `0..15`).
    pub idtype: Option<u8>,
    /// Signature length in 4-byte words (`siglen`, range/enum: `0..15`).
    pub siglen: Option<u8>,
    /// Hash type (0=None, 1=MD5, 2=SHA1) (`hashtype`, range/enum: `0..15`).
    pub hashtype: Option<u8>,
    /// Auth type (0=None, 1=Hash, 2=PubKey) (`authtype`, range/enum: `0..15`).
    pub authtype: Option<u8>,
    /// Opcode (0=Noop, 1=Forward, 2=EchoReq, 3=EchoResp) (`opcode`, range/enum: `0..15`).
    pub opcode: Option<u8>,
    /// Inner Next Header (41=IPv6, 4=IPv4, 59=None) (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Epoch timestamp (`epoch`, range/enum: `0..4294967295`).
    pub epoch: Option<u32>,
    /// Tunnel endpoint identity (`identity`, range/enum: `IPv4/bytes`).
    pub identity: Option<IpAddr>,
    /// Shorthand for opcode=1 (`forward`, range/enum: `bool`).
    pub forward: Option<bool>,
    /// Shorthand for opcode=2 (`echo`, range/enum: `bool`).
    pub echo: Option<bool>,
}

impl<'a> AyiyaSpec {
    /// Applies a single parsed `ayiya` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("idlen", FieldVal::U64(v)) => {
                self.idlen = Some(u8::try_from(*v).map_err(|_| "idlen out of range")?)
            }
            ("idtype", FieldVal::U64(v)) => {
                self.idtype = Some(u8::try_from(*v).map_err(|_| "idtype out of range")?)
            }
            ("siglen", FieldVal::U64(v)) => {
                self.siglen = Some(u8::try_from(*v).map_err(|_| "siglen out of range")?)
            }
            ("hashtype", FieldVal::U64(v)) => {
                self.hashtype = Some(u8::try_from(*v).map_err(|_| "hashtype out of range")?)
            }
            ("authtype", FieldVal::U64(v)) => {
                self.authtype = Some(u8::try_from(*v).map_err(|_| "authtype out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("epoch", FieldVal::U64(v)) => {
                self.epoch = Some(u32::try_from(*v).map_err(|_| "epoch out of range")?)
            }
            ("identity", FieldVal::Ip(v)) => self.identity = Some(*v),
            ("forward", FieldVal::Bool(v)) => self.forward = Some(*v),
            ("forward", FieldVal::Flag) => self.forward = Some(true),
            ("echo", FieldVal::Bool(v)) => self.echo = Some(*v),
            ("echo", FieldVal::Flag) => self.echo = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

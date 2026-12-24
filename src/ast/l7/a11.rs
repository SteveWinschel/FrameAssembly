//! 3GPP2 A11 Signaling (`a11`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP2 A.S0009 / RFC 3344. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// 3GPP2 A11 Signaling (`a11`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct A11Spec {
    /// Message type 1 (Registration Request) (`regreq`, range/enum: `bool`).
    pub regreq: bool,
    /// Message type 3 (Registration Reply) (`regrep`, range/enum: `bool`).
    pub regrep: bool,
    /// Message type 20 (Registration Update) (`regupd`, range/enum: `bool`).
    pub regupd: bool,
    /// Message type 22 (Registration Acknowledge) (`regack`, range/enum: `bool`).
    pub regack: bool,
    /// Message type 24 (Session Update) (`sessupd`, range/enum: `bool`).
    pub sessupd: bool,
    /// Message type 26 (Session Acknowledge) (`sessack`, range/enum: `bool`).
    pub sessack: bool,
    /// A11 registration flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Registration lifetime in seconds (`lifetime`, range/enum: `0..65535`).
    pub lifetime: Option<u16>,
    /// Home Address field (`homeaddr`, range/enum: `IPv4`).
    pub homeaddr: Option<IpAddr>,
    /// Home Agent / PDSN address (`homeagent`, range/enum: `IPv4`).
    pub homeagent: Option<IpAddr>,
    /// Care-of Address / PCF address (`coa`, range/enum: `IPv4`).
    pub coa: Option<IpAddr>,
    /// 64-bit Identification field (`ident`, range/enum: `0..2^64-1`).
    pub ident: Option<u64>,
    /// Reply code for Registration Reply (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
}

impl<'a> A11Spec {
    /// Applies a single parsed `a11` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("regreq", FieldVal::Flag) => self.regreq = true,
            ("regrep", FieldVal::Flag) => self.regrep = true,
            ("regupd", FieldVal::Flag) => self.regupd = true,
            ("regack", FieldVal::Flag) => self.regack = true,
            ("sessupd", FieldVal::Flag) => self.sessupd = true,
            ("sessack", FieldVal::Flag) => self.sessack = true,
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u16::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("homeaddr", FieldVal::Ip(v)) => self.homeaddr = Some(*v),
            ("homeagent", FieldVal::Ip(v)) => self.homeagent = Some(*v),
            ("coa", FieldVal::Ip(v)) => self.coa = Some(*v),
            ("ident", FieldVal::U64(v)) => self.ident = Some(*v),
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

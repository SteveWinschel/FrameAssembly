//! Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1075 / draft-ietf-idmr-dvmrp-v3. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DvmrpSpec {
    /// DVMRP code (1=Probe, 2=Report, 3=AskNbrs, 7=Prune, 8=Graft, 9=GraftAck) (`code`, range/enum: `1..9`).
    pub code: Option<u8>,
    /// Shorthand for code=1 (Probe) (`probe`, range/enum: `bool`).
    pub probe: Option<bool>,
    /// Shorthand for code=2 (Report) (`report`, range/enum: `bool`).
    pub report: Option<bool>,
    /// Shorthand for code=7 (Prune) (`prune`, range/enum: `bool`).
    pub prune: Option<bool>,
    /// Shorthand for code=8 (Graft) (`graft`, range/enum: `bool`).
    pub graft: Option<bool>,
    /// Shorthand for code=9 (GraftAck) (`graftack`, range/enum: `bool`).
    pub graftack: Option<bool>,
    /// RFC 1071 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// DVMRP v3 capabilities byte (`capabilities`, range/enum: `0..255`).
    pub capabilities: Option<u8>,
    /// Minor version (0xFF = v3) (`minorver`, range/enum: `0..255`).
    pub minorver: Option<u8>,
    /// Major version (3) (`majorver`, range/enum: `0..255`).
    pub majorver: Option<u8>,
    /// Probe generation ID (`genid`, range/enum: `0..4294967295`).
    pub genid: Option<u32>,
    /// Optional group IP for Prune/Graft (`group`, range/enum: `IPv4`).
    pub group: Option<IpAddr>,
    /// Optional source IP for Prune/Graft (`source`, range/enum: `IPv4`).
    pub source: Option<IpAddr>,
}

impl<'a> DvmrpSpec {
    /// Applies a single parsed `dvmrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?)
            }
            ("probe", FieldVal::Bool(v)) => self.probe = Some(*v),
            ("probe", FieldVal::Flag) => self.probe = Some(true),
            ("report", FieldVal::Bool(v)) => self.report = Some(*v),
            ("report", FieldVal::Flag) => self.report = Some(true),
            ("prune", FieldVal::Bool(v)) => self.prune = Some(*v),
            ("prune", FieldVal::Flag) => self.prune = Some(true),
            ("graft", FieldVal::Bool(v)) => self.graft = Some(*v),
            ("graft", FieldVal::Flag) => self.graft = Some(true),
            ("graftack", FieldVal::Bool(v)) => self.graftack = Some(*v),
            ("graftack", FieldVal::Flag) => self.graftack = Some(true),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("capabilities", FieldVal::U64(v)) => {
                self.capabilities = Some(u8::try_from(*v).map_err(|_| "capabilities out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u8::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u8::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("genid", FieldVal::U64(v)) => {
                self.genid = Some(u32::try_from(*v).map_err(|_| "genid out of range")?)
            }
            ("group", FieldVal::Ip(v)) => self.group = Some(*v),
            ("source", FieldVal::Ip(v)) => self.source = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

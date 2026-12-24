//! Inter-Domain Policy Routing Protocol (IDPR) (`idpr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1479 (IANA 35). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Inter-Domain Policy Routing Protocol (IDPR) (`idpr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdprSpec {
    /// IDPR version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// IDPR message type (data/setup/accept/teardown) (`mtype`, range/enum: `0..255`).
    pub mtype: Option<u8>,
    /// Total IDPR message length (`msglen`, range/enum: `8..65535`).
    pub msglen: Option<u16>,
    /// Policy path identifier (`pathid`, range/enum: `0..4294967295`).
    pub pathid: Option<u32>,
}

impl<'a> IdprSpec {
    /// Applies a single parsed `idpr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("pathid", FieldVal::U64(v)) => {
                self.pathid = Some(u32::try_from(*v).map_err(|_| "pathid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

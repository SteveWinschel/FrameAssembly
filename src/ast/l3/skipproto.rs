//! Simple Key-Management for IP (SKIP) (`skipproto`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2356 (IANA 57). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Simple Key-Management for IP (SKIP) (`skipproto`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SkipprotoSpec {
    /// SKIP version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Kij encryption algorithm (`kijalg`, range/enum: `0..255`).
    pub kijalg: Option<u8>,
    /// Kp traffic key encryption algorithm (`kpalg`, range/enum: `0..255`).
    pub kpalg: Option<u8>,
    /// MAC/integrity algorithm (`miralg`, range/enum: `0..255`).
    pub miralg: Option<u8>,
    /// Source namespace identifier (`nsid`, range/enum: `0..255`).
    pub nsid: Option<u8>,
    /// Destination namespace identifier (`ndid`, range/enum: `0..255`).
    pub ndid: Option<u8>,
    /// Next header protocol number (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Master key identifier bytes (`mkid`, range/enum: `bytes`).
    pub mkid: Option<Vec<u8>>,
}

impl<'a> SkipprotoSpec {
    /// Applies a single parsed `skipproto` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("kijalg", FieldVal::U64(v)) => {
                self.kijalg = Some(u8::try_from(*v).map_err(|_| "kijalg out of range")?);
            }
            ("kpalg", FieldVal::U64(v)) => {
                self.kpalg = Some(u8::try_from(*v).map_err(|_| "kpalg out of range")?);
            }
            ("miralg", FieldVal::U64(v)) => {
                self.miralg = Some(u8::try_from(*v).map_err(|_| "miralg out of range")?);
            }
            ("nsid", FieldVal::U64(v)) => {
                self.nsid = Some(u8::try_from(*v).map_err(|_| "nsid out of range")?);
            }
            ("ndid", FieldVal::U64(v)) => {
                self.ndid = Some(u8::try_from(*v).map_err(|_| "ndid out of range")?);
            }
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("mkid", FieldVal::Bytes(v)) => self.mkid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

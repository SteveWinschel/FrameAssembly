//! Exterior Gateway Protocol (EGP) (`egp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 888 / RFC 904 (IANA 8). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Exterior Gateway Protocol (EGP) (`egp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EgpSpec {
    /// EGP version (2) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Message type (1=Update, 2=Poll, 3=NeighborAcq, 5=Hello, 8=Error) (`mtype`, range/enum: `1..255`).
    pub mtype: Option<u8>,
    /// Type-specific code (0=Request, 1=Confirm, 2=Refuse, 3=Cease) (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
    /// Status/reason field (`status`, range/enum: `0..255`).
    pub status: Option<u8>,
    /// One's complement checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Autonomous System number (`asnum`, range/enum: `0..65535`).
    pub asnum: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Optional EGP message body (`egpdata`, range/enum: `bytes`).
    pub egpdata: Option<Vec<u8>>,
}

impl<'a> EgpSpec {
    /// Applies a single parsed `egp` modifier onto this specification.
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
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("asnum", FieldVal::U64(v)) => {
                self.asnum = Some(u16::try_from(*v).map_err(|_| "asnum out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("egpdata", FieldVal::Bytes(v)) => self.egpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

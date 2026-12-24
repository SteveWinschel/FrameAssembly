//! Host Monitoring Protocol (HMP) (`hmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 869 (IANA 20). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Host Monitoring Protocol (HMP) (`hmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HmpSpec {
    /// HMP message type (1=StatusReq, 2=StatusRep, 3=Event, 4=Ack) (`mtype`, range/enum: `0..255`).
    pub mtype: Option<u8>,
    /// HMP version / subtype (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Sequence / transaction identifier (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Monitoring payload bytes (`hmpdata`, range/enum: `bytes`).
    pub hmpdata: Option<Vec<u8>>,
}

impl<'a> HmpSpec {
    /// Applies a single parsed `hmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("hmpdata", FieldVal::Bytes(v)) => self.hmpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Bulk Data Transfer Protocol (NETBLT) (`netblt`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 998 (IANA 30). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Bulk Data Transfer Protocol (NETBLT) (`netblt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetbltSpec {
    /// NETBLT version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Packet type (OPEN/DATA/CONTROL/GO/OK/RESEND/ABORT) (`pkttype`, range/enum: `0..15`).
    pub pkttype: Option<u8>,
    /// Connection identifier (`connid`, range/enum: `0..65535`).
    pub connid: Option<u16>,
    /// Packet sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Acknowledgment number (`nbaltack`, range/enum: `0..4294967295`).
    pub nbaltack: Option<u32>,
    /// Destination port (`nbdport`, range/enum: `0..65535`).
    pub nbdport: Option<u16>,
    /// Source port (`nbsport`, range/enum: `0..65535`).
    pub nbsport: Option<u16>,
}

impl<'a> NetbltSpec {
    /// Applies a single parsed `netblt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("connid", FieldVal::U64(v)) => {
                self.connid = Some(u16::try_from(*v).map_err(|_| "connid out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("nbaltack", FieldVal::U64(v)) => {
                self.nbaltack = Some(u32::try_from(*v).map_err(|_| "nbaltack out of range")?);
            }
            ("nbdport", FieldVal::U64(v)) => {
                self.nbdport = Some(u16::try_from(*v).map_err(|_| "nbdport out of range")?);
            }
            ("nbsport", FieldVal::U64(v)) => {
                self.nbsport = Some(u16::try_from(*v).map_err(|_| "nbsport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

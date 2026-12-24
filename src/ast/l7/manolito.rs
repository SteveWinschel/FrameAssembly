//! Blubster/Piolet MANOLITO (`manolito`) Abstract Syntax Tree definitions.
//!
//! Standard: MANOLITO P2P Wire Protocol (UDP 41170). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Blubster/Piolet MANOLITO (`manolito`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManolitoSpec<'a> {
    /// MANOLITO 32-bit header checksum (`checksum`, range/enum: `0..4294967295`).
    pub checksum: Option<u32>,
    /// Packet sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Forwarded source IPv4 address (`srcip`, range/enum: `IPv4`).
    pub srcip: Option<&'a str>,
    /// Destination IPv4 address (`dstip`, range/enum: `IPv4`).
    pub dstip: Option<&'a str>,
    /// Message options bitfield (`options`, range/enum: `0..4294967295`).
    pub options: Option<u32>,
    /// Optional string field value (`text`, range/enum: `0..128 bytes`).
    pub text: Option<&'a str>,
}

impl<'a> ManolitoSpec<'a> {
    /// Applies a single parsed `manolito` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u32::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("srcip", FieldVal::Str(v)) => self.srcip = Some(*v),
            ("dstip", FieldVal::Str(v)) => self.dstip = Some(*v),
            ("options", FieldVal::U64(v)) => {
                self.options = Some(u32::try_from(*v).map_err(|_| "options out of range")?);
            }
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

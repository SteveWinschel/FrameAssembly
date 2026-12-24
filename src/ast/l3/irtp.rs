//! Internet Reliable Transaction Protocol (IRTP) (`irtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 938 (IANA 28). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Internet Reliable Transaction Protocol (IRTP) (`irtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IrtpSpec {
    /// Packet type (0=SYNCH, 1=SYNCH_ACK, 2=DATA, 3=DATA_ACK, 4=PORT_NAK) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Control flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// IRTP multiplex port (`irtpport`, range/enum: `0..65535`).
    pub irtpport: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Total IRTP packet length (`irtplen`, range/enum: `12..65535`).
    pub irtplen: Option<u16>,
    /// One's complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
}

impl<'a> IrtpSpec {
    /// Applies a single parsed `irtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("irtpport", FieldVal::U64(v)) => {
                self.irtpport = Some(u16::try_from(*v).map_err(|_| "irtpport out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("irtplen", FieldVal::U64(v)) => {
                self.irtplen = Some(u16::try_from(*v).map_err(|_| "irtplen out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.15.4-2020. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ieee802154Spec {
    /// 802.15.4 RF channel (`channel`, range/enum: `11..26`).
    pub channel: Option<u8>,
    /// Link Quality Indicator (`lqi`, range/enum: `0..255`).
    pub lqi: Option<u8>,
    /// Destination PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// Short destination address (`dstshort`, range/enum: `0..65535`).
    pub dstshort: Option<u16>,
    /// Short source address (`srcshort`, range/enum: `0..65535`).
    pub srcshort: Option<u16>,
    /// MAC Frame Control Field (`fcf`, range/enum: `0..65535`).
    pub fcf: Option<u16>,
    /// MAC sequence number (`macseq`, range/enum: `0..255`).
    pub macseq: Option<u8>,
    /// MAC payload bytes (`macdata`, range/enum: `0..114B`).
    pub macdata: Option<Vec<u8>>,
}

impl<'a> Ieee802154Spec {
    /// Applies a single parsed `ieee802154` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("lqi", FieldVal::U64(v)) => {
                self.lqi = Some(u8::try_from(*v).map_err(|_| "lqi out of range")?);
            }
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("dstshort", FieldVal::U64(v)) => {
                self.dstshort = Some(u16::try_from(*v).map_err(|_| "dstshort out of range")?);
            }
            ("srcshort", FieldVal::U64(v)) => {
                self.srcshort = Some(u16::try_from(*v).map_err(|_| "srcshort out of range")?);
            }
            ("fcf", FieldVal::U64(v)) => {
                self.fcf = Some(u16::try_from(*v).map_err(|_| "fcf out of range")?);
            }
            ("macseq", FieldVal::U64(v)) => {
                self.macseq = Some(u8::try_from(*v).map_err(|_| "macseq out of range")?);
            }
            ("macdata", FieldVal::Bytes(v)) => self.macdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.15.4-2020 (Wireshark EtherType 0x809A). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WpanethSpec {
    /// MAC Frame Control Field (`fcf`, range/enum: `0..65535`).
    pub fcf: Option<u16>,
    /// MAC sequence number (`macseq`, range/enum: `0..255`).
    pub macseq: Option<u8>,
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// Short destination (`dstshort`, range/enum: `0..65535`).
    pub dstshort: Option<u16>,
    /// Short source (`srcshort`, range/enum: `0..65535`).
    pub srcshort: Option<u16>,
    /// MAC payload (`macdata`, range/enum: `0..114B`).
    pub macdata: Option<Vec<u8>>,
}

impl<'a> WpanethSpec {
    /// Applies a single parsed `wpaneth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("fcf", FieldVal::U64(v)) => {
                self.fcf = Some(u16::try_from(*v).map_err(|_| "fcf out of range")?);
            }
            ("macseq", FieldVal::U64(v)) => {
                self.macseq = Some(u8::try_from(*v).map_err(|_| "macseq out of range")?);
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
            ("macdata", FieldVal::Bytes(v)) => self.macdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! 3GPP LTE RRC over UDP (`lterrcudp`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3GPP LTE RRC over UDP (`lterrcudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LterrcudpSpec {
    /// RRC logical channel hint (0=UL-CCCH, 1=DL-CCCH, 2=BCCH-BCH, ...) (`channel`, range/enum: `0..6`).
    pub channel: Option<u8>,
    /// Raw 3GPP TS 36.331 Unaligned PER PDU bytes (`uperbytes`, range/enum: `1..512 bytes`).
    pub uperbytes: Option<Vec<u8>>,
}

impl<'a> LterrcudpSpec {
    /// Applies a single parsed `lterrcudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("uperbytes", FieldVal::Bytes(v)) => self.uperbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

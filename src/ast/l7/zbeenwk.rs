//! ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee PRO R22 §3.3. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeenwkSpec {
    /// 802.15.4 RF channel (`channel`, range/enum: `11..26`).
    pub channel: Option<u8>,
    /// PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// NWK Frame Control Field (`nwkfcf`, range/enum: `0..65535`).
    pub nwkfcf: Option<u16>,
    /// NWK destination address (`nwkdst`, range/enum: `0..65535`).
    pub nwkdst: Option<u16>,
    /// NWK source address (`nwksrc`, range/enum: `0..65535`).
    pub nwksrc: Option<u16>,
    /// NWK hop radius (`radius`, range/enum: `0..255`).
    pub radius: Option<u8>,
    /// NWK sequence number (`nwkseq`, range/enum: `0..255`).
    pub nwkseq: Option<u8>,
    /// NWK payload (`nwkdata`, range/enum: `0..100B`).
    pub nwkdata: Option<Vec<u8>>,
}

impl<'a> ZbeenwkSpec {
    /// Applies a single parsed `zbeenwk` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("nwkfcf", FieldVal::U64(v)) => {
                self.nwkfcf = Some(u16::try_from(*v).map_err(|_| "nwkfcf out of range")?);
            }
            ("nwkdst", FieldVal::U64(v)) => {
                self.nwkdst = Some(u16::try_from(*v).map_err(|_| "nwkdst out of range")?);
            }
            ("nwksrc", FieldVal::U64(v)) => {
                self.nwksrc = Some(u16::try_from(*v).map_err(|_| "nwksrc out of range")?);
            }
            ("radius", FieldVal::U64(v)) => {
                self.radius = Some(u8::try_from(*v).map_err(|_| "radius out of range")?);
            }
            ("nwkseq", FieldVal::U64(v)) => {
                self.nwkseq = Some(u8::try_from(*v).map_err(|_| "nwkseq out of range")?);
            }
            ("nwkdata", FieldVal::Bytes(v)) => self.nwkdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

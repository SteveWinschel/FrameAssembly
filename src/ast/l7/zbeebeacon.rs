//! ZigBee Beacon Frame (`zbeebeacon`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee PRO R22 §3.6.7. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZigBee Beacon Frame (`zbeebeacon`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeebeaconSpec {
    /// Source PAN ID (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// Coordinator short address (`srcshort`, range/enum: `0..65535`).
    pub srcshort: Option<u16>,
    /// 802.15.4 Superframe spec (`superframe`, range/enum: `0..65535`).
    pub superframe: Option<u16>,
    /// ZigBee Stack Profile (2=PRO) (`stackprof`, range/enum: `0..15`).
    pub stackprof: Option<u8>,
    /// 64-bit Extended PAN ID (`epid`, range/enum: `8B`).
    pub epid: Option<Vec<u8>>,
}

impl<'a> ZbeebeaconSpec {
    /// Applies a single parsed `zbeebeacon` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("srcshort", FieldVal::U64(v)) => {
                self.srcshort = Some(u16::try_from(*v).map_err(|_| "srcshort out of range")?);
            }
            ("superframe", FieldVal::U64(v)) => {
                self.superframe = Some(u16::try_from(*v).map_err(|_| "superframe out of range")?);
            }
            ("stackprof", FieldVal::U64(v)) => {
                self.stackprof = Some(u8::try_from(*v).map_err(|_| "stackprof out of range")?);
            }
            ("epid", FieldVal::Bytes(v)) => self.epid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

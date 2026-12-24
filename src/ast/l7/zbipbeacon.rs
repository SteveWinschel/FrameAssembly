//! ZigBee IP Beacon (`zbipbeacon`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee IP / IEEE 802.15.4 Beacon (protocol ID 0x02). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ZigBee IP Beacon (`zbipbeacon`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbipbeaconSpec {
    /// Beacon protocol ID (2=ZigBee IP) (`protoid`, range/enum: `0..255`).
    pub protoid: Option<u8>,
}

impl<'a> ZbipbeaconSpec {
    /// Applies a single parsed `zbipbeacon` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u8::try_from(*v).map_err(|_| "protoid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

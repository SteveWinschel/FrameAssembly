//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) Abstract Syntax Tree definitions.
//!
//! Standard: NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nxp802154snifferSpec<'a> {
    /// Timestamp in 16us symbol periods (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Null-terminated sniffer ID string (`snifferid`, range/enum: `1..32 bytes`).
    pub snifferid: Option<&'a str>,
    /// IEEE 802.15.4 RF channel (`channel`, range/enum: `11..26`).
    pub channel: Option<u8>,
    /// Link Quality Indicator (`lqi`, range/enum: `0..255`).
    pub lqi: Option<u8>,
    /// Encapsulated IEEE 802.15.4 MAC frame (`wpanbytes`, range/enum: `0..127 bytes`).
    pub wpanbytes: Option<Vec<u8>>,
}

impl<'a> Nxp802154snifferSpec<'a> {
    /// Applies a single parsed `nxp802154sniffer` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("snifferid", FieldVal::Str(v)) => self.snifferid = Some(*v),
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("lqi", FieldVal::U64(v)) => {
                self.lqi = Some(u8::try_from(*v).map_err(|_| "lqi out of range")?);
            }
            ("wpanbytes", FieldVal::Bytes(v)) => self.wpanbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

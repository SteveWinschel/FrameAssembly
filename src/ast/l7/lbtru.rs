//! 29West LBT Reliable Unicast (`lbtru`) Abstract Syntax Tree definitions.
//!
//! Standard: Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// 29West LBT Reliable Unicast (`lbtru`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LbtruSpec {
    /// LBT-RU header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// LBT-RU message type (DATA, SM, NAK, NCF, ACK, CREQ, CRSP) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Next option header type (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Header flags (SYN, RX) (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Sequence number (`sqn`, range/enum: `0..4294967295`).
    pub sqn: Option<u32>,
    /// Trailing edge sequence number (`trailsqn`, range/enum: `0..4294967295`).
    pub trailsqn: Option<u32>,
    /// Leading edge sequence number (`leadsqn`, range/enum: `0..4294967295`).
    pub leadsqn: Option<u32>,
    /// Optional SID option session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
}

impl<'a> LbtruSpec {
    /// Applies a single parsed `lbtru` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("sqn", FieldVal::U64(v)) => {
                self.sqn = Some(u32::try_from(*v).map_err(|_| "sqn out of range")?);
            }
            ("trailsqn", FieldVal::U64(v)) => {
                self.trailsqn = Some(u32::try_from(*v).map_err(|_| "trailsqn out of range")?);
            }
            ("leadsqn", FieldVal::U64(v)) => {
                self.leadsqn = Some(u32::try_from(*v).map_err(|_| "leadsqn out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

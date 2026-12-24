//! 29West LBT Reliable Multicast (`lbtrm`) Abstract Syntax Tree definitions.
//!
//! Standard: Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// 29West LBT Reliable Multicast (`lbtrm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LbtrmSpec {
    /// LBT-RM header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// LBT-RM message type (DATA, SM, NAK, NCF) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Next option header type (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Source unicast port (`ucastport`, range/enum: `0..65535`).
    pub ucastport: Option<u16>,
    /// Transport session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Data or SM sequence number (`sqn`, range/enum: `0..4294967295`).
    pub sqn: Option<u32>,
    /// Trailing edge sequence number (`trailsqn`, range/enum: `0..4294967295`).
    pub trailsqn: Option<u32>,
    /// Leading edge sequence number (`leadsqn`, range/enum: `0..4294967295`).
    pub leadsqn: Option<u32>,
    /// FEC flags byte (`fectype`, range/enum: `0..255`).
    pub fectype: Option<u8>,
}

impl<'a> LbtrmSpec {
    /// Applies a single parsed `lbtrm` modifier onto this specification.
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
            ("ucastport", FieldVal::U64(v)) => {
                self.ucastport = Some(u16::try_from(*v).map_err(|_| "ucastport out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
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
            ("fectype", FieldVal::U64(v)) => {
                self.fectype = Some(u8::try_from(*v).map_err(|_| "fectype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! BSD Time Synchronization Protocol (timed) (`tsp`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD timed(8) Time Synchronization Protocol (UDP 525). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// BSD Time Synchronization Protocol (timed) (`tsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TspSpec<'a> {
    /// TSP message type (1=ANY, 2=ADJTIME, 3=ACK, ...) (`type`, range/enum: `0..24`).
    pub r#type: Option<u8>,
    /// TSP protocol version (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Message sequence number (`sequence`, range/enum: `0..65535`).
    pub sequence: Option<u16>,
    /// Timestamp seconds (`sec`, range/enum: `0..4294967295`).
    pub sec: Option<u32>,
    /// Timestamp microseconds (`usec`, range/enum: `0..999999`).
    pub usec: Option<u32>,
    /// Hop count (loop/master msgs) (`hopcnt`, range/enum: `0..255`).
    pub hopcnt: Option<u8>,
    /// Sender machine name (`hostname`, range/enum: `NUL-terminated ASCII`).
    pub hostname: Option<&'a str>,
}

impl<'a> TspSpec<'a> {
    /// Applies a single parsed `tsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u16::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("sec", FieldVal::U64(v)) => {
                self.sec = Some(u32::try_from(*v).map_err(|_| "sec out of range")?);
            }
            ("usec", FieldVal::U64(v)) => {
                self.usec = Some(u32::try_from(*v).map_err(|_| "usec out of range")?);
            }
            ("hopcnt", FieldVal::U64(v)) => {
                self.hopcnt = Some(u8::try_from(*v).map_err(|_| "hopcnt out of range")?);
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

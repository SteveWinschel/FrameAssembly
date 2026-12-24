//! Kismet Drone/Server Protocol (`kdsp`) Abstract Syntax Tree definitions.
//!
//! Standard: Kismet Drone/Server Binary Protocol (KDSP, TCP 2502). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Kismet Drone/Server Protocol (`kdsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KdspSpec<'a> {
    /// KDSP command opcode (0=NULL/Keepalive, 1=HELO, 2=STRING, 3=CPACKET) (`command`, range/enum: `0..255`).
    pub command: Option<u32>,
    /// KDSP protocol version in HELO command (`kdspver`, range/enum: `0..65535`).
    pub kdspver: Option<u32>,
    /// Server version string in HELO command (`serverver`, range/enum: `0..32 bytes`).
    pub serverver: Option<&'a str>,
    /// Drone hostname string in HELO command (`hostname`, range/enum: `0..32 bytes`).
    pub hostname: Option<&'a str>,
    /// String message flags (`strflags`, range/enum: `0..4294967295`).
    pub strflags: Option<u32>,
    /// Text message in STRING command (`message`, range/enum: `0..255 bytes`).
    pub message: Option<&'a str>,
    /// Radio capture frequency MHz (`freq`, range/enum: `0..65535`).
    pub freq: Option<u16>,
    /// Signal power dBm (`signal`, range/enum: `-200..200`).
    pub signal: Option<i16>,
    /// Noise floor dBm (`noise`, range/enum: `-200..200`).
    pub noise: Option<i16>,
    /// Wireless channel number (`channel`, range/enum: `0..255`).
    pub channel: Option<u16>,
}

impl<'a> KdspSpec<'a> {
    /// Applies a single parsed `kdsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u32::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("kdspver", FieldVal::U64(v)) => {
                self.kdspver = Some(u32::try_from(*v).map_err(|_| "kdspver out of range")?);
            }
            ("serverver", FieldVal::Str(v)) => self.serverver = Some(*v),
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("strflags", FieldVal::U64(v)) => {
                self.strflags = Some(u32::try_from(*v).map_err(|_| "strflags out of range")?);
            }
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            ("freq", FieldVal::U64(v)) => {
                self.freq = Some(u16::try_from(*v).map_err(|_| "freq out of range")?);
            }
            ("signal", FieldVal::I64(v)) => {
                self.signal = Some(i16::try_from(*v).map_err(|_| "signal out of range")?);
            }
            ("noise", FieldVal::I64(v)) => {
                self.noise = Some(i16::try_from(*v).map_err(|_| "noise out of range")?);
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u16::try_from(*v).map_err(|_| "channel out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Flight Message Transfer Protocol (FMTP) (`fmtp`) Abstract Syntax Tree definitions.
//!
//! Standard: EUROCONTROL-SPEC-0100 (FMTP v2). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Flight Message Transfer Protocol (FMTP) (`fmtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FmtpSpec<'a> {
    /// FMTP protocol version (2 for v2) (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// Reserved header byte (`reserved`, range/enum: `0..=255`).
    pub reserved: Option<u8>,
    /// FMTP message type (1=Op, 2=Operator, 3=ID, 4=System) (`msgtype`, range/enum: `operational|operator|identification|system|u8`).
    pub msgtype: Option<&'a str>,
    /// OLDI/system message payload string (`data`, range/enum: `0..=1024 ASCII`).
    pub data: Option<&'a str>,
    /// Raw binary message payload bytes (`hexdata`, range/enum: `0..=1024 bytes`).
    pub hexdata: Option<Vec<u8>>,
    /// Optional override of 16-bit PDU length field (0=auto) (`lengthoverride`, range/enum: `0..=65535`).
    pub lengthoverride: Option<u16>,
    /// Convenience tag appended when building operational sample (`callsign`, range/enum: `0..=16 ASCII`).
    pub callsign: Option<&'a str>,
    /// Optional ATC unit origin identifier (`origin`, range/enum: `0..=8 ASCII`).
    pub origin: Option<&'a str>,
    /// Optional ATC unit destination identifier (`dest`, range/enum: `0..=8 ASCII`).
    pub dest: Option<&'a str>,
    /// System message text preset (`systemid`, range/enum: `heartbeat|startup|shutdown|custom`).
    pub systemid: Option<&'a str>,
}

impl<'a> FmtpSpec<'a> {
    /// Applies a single parsed `fmtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("hexdata", FieldVal::Bytes(v)) => self.hexdata = Some(v.clone()),
            ("lengthoverride", FieldVal::U64(v)) => {
                self.lengthoverride =
                    Some(u16::try_from(*v).map_err(|_| "lengthoverride out of range")?)
            }
            ("callsign", FieldVal::Str(v)) => self.callsign = Some(*v),
            ("origin", FieldVal::Str(v)) => self.origin = Some(*v),
            ("dest", FieldVal::Str(v)) => self.dest = Some(*v),
            ("systemid", FieldVal::Str(v)) => self.systemid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

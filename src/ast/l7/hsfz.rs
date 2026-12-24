//! BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`) Abstract Syntax Tree definitions.
//!
//! Standard: BMW HSFZ Automotive Diagnostic Transport (TCP 6801 / UDP 6811). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HsfzSpec<'a> {
    /// Control word (0x0001=Diagnostic/UDS, 0x0002=Ack, 0x0011=AliveCheck) (`ctrlword`, range/enum: `0..65535`).
    pub ctrlword: Option<u16>,
    /// HSFZ source logical address (0xF4=Tester) (`srcaddr`, range/enum: `0..255`).
    pub srcaddr: Option<u8>,
    /// HSFZ target ECU logical address (`targetaddr`, range/enum: `0..255`).
    pub targetaddr: Option<u8>,
    /// Diagnostic UDS payload bytes (default 3E00 TesterPresent) (`udsdata`, range/enum: `0..4095 bytes`).
    pub udsdata: Option<Vec<u8>>,
    /// Optional identification string (`idstr`, range/enum: `0..64 bytes`).
    pub idstr: Option<&'a str>,
}

impl<'a> HsfzSpec<'a> {
    /// Applies a single parsed `hsfz` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ctrlword", FieldVal::U64(v)) => {
                self.ctrlword = Some(u16::try_from(*v).map_err(|_| "ctrlword out of range")?);
            }
            ("srcaddr", FieldVal::U64(v)) => {
                self.srcaddr = Some(u8::try_from(*v).map_err(|_| "srcaddr out of range")?);
            }
            ("targetaddr", FieldVal::U64(v)) => {
                self.targetaddr = Some(u8::try_from(*v).map_err(|_| "targetaddr out of range")?);
            }
            ("udsdata", FieldVal::Bytes(v)) => self.udsdata = Some(v.clone()),
            ("idstr", FieldVal::Str(v)) => self.idstr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

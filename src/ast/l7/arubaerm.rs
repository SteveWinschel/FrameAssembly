//! Aruba Encapsulated Remote Mirroring (`arubaerm`) Abstract Syntax Tree definitions.
//!
//! Standard: Aruba ERM PCAP-Type-0 Mirroring (UDP 5555). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Aruba Encapsulated Remote Mirroring (`arubaerm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArubaermSpec {
    /// Capture timestamp seconds (`tssec`, range/enum: `0..4294967295`).
    pub tssec: Option<u32>,
    /// Capture timestamp microseconds (`tsusec`, range/enum: `0..999999`).
    pub tsusec: Option<u32>,
    /// Included captured frame length (`incllen`, range/enum: `0..65535`).
    pub incllen: Option<u32>,
    /// Original frame length (`origlen`, range/enum: `0..65535`).
    pub origlen: Option<u32>,
    /// Mirrored 802.11 frame bytes (`rawframe`, range/enum: `0..1400B`).
    pub rawframe: Option<Vec<u8>>,
}

impl<'a> ArubaermSpec {
    /// Applies a single parsed `arubaerm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tssec", FieldVal::U64(v)) => {
                self.tssec = Some(u32::try_from(*v).map_err(|_| "tssec out of range")?);
            }
            ("tsusec", FieldVal::U64(v)) => {
                self.tsusec = Some(u32::try_from(*v).map_err(|_| "tsusec out of range")?);
            }
            ("incllen", FieldVal::U64(v)) => {
                self.incllen = Some(u32::try_from(*v).map_err(|_| "incllen out of range")?);
            }
            ("origlen", FieldVal::U64(v)) => {
                self.origlen = Some(u32::try_from(*v).map_err(|_| "origlen out of range")?);
            }
            ("rawframe", FieldVal::Bytes(v)) => self.rawframe = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

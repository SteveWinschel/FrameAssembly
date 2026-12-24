//! Arista Vendor Specific Protocol (`avsp`) Abstract Syntax Tree definitions.
//!
//! Standard: Arista Metamako / EOS AVSP Timestamping Trailer/Header (EtherType 0xD28B). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Arista Vendor Specific Protocol (`avsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvspSpec {
    /// AVSP message subtype (`subtype`, range/enum: `0..65535`).
    pub subtype: Option<u16>,
    /// Timestamp header version (`tsver`, range/enum: `0..255`).
    pub tsver: Option<u8>,
    /// TAI vs UTC timescale flag (`tai`, range/enum: `0..1`).
    pub tai: Option<u8>,
    /// Timestamp seconds (`sec`, range/enum: `0..18446744073709551615`).
    pub sec: Option<u64>,
    /// Timestamp nanoseconds (`nsec`, range/enum: `0..999999999`).
    pub nsec: Option<u32>,
    /// Capture switch/device ID (`deviceid`, range/enum: `0..4294967295`).
    pub deviceid: Option<u32>,
    /// Ingress port ID (`portid`, range/enum: `0..65535`).
    pub portid: Option<u16>,
    /// Switch metadata payload (`hwinfo`, range/enum: `0..64B`).
    pub hwinfo: Option<Vec<u8>>,
}

impl<'a> AvspSpec {
    /// Applies a single parsed `avsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u16::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("tsver", FieldVal::U64(v)) => {
                self.tsver = Some(u8::try_from(*v).map_err(|_| "tsver out of range")?);
            }
            ("tai", FieldVal::U64(v)) => {
                self.tai = Some(u8::try_from(*v).map_err(|_| "tai out of range")?);
            }
            ("sec", FieldVal::U64(v)) => self.sec = Some(*v),
            ("nsec", FieldVal::U64(v)) => {
                self.nsec = Some(u32::try_from(*v).map_err(|_| "nsec out of range")?);
            }
            ("deviceid", FieldVal::U64(v)) => {
                self.deviceid = Some(u32::try_from(*v).map_err(|_| "deviceid out of range")?);
            }
            ("portid", FieldVal::U64(v)) => {
                self.portid = Some(u16::try_from(*v).map_err(|_| "portid out of range")?);
            }
            ("hwinfo", FieldVal::Bytes(v)) => self.hwinfo = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

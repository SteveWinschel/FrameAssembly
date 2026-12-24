//! ASAM Capture Module Protocol (CMP) (`asamcmp`) Abstract Syntax Tree definitions.
//!
//! Standard: ASAM CMP v1.0. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ASAM Capture Module Protocol (CMP) (`asamcmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AsamcmpSpec<'a> {
    /// ASAM CMP header version byte (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// Capture module device identifier (`deviceid`, range/enum: `0..=65535`).
    pub deviceid: Option<u16>,
    /// ASAM CMP message type (0x01 Data, 0x02 Control, 0x03 Status) (`msgtype`, range/enum: `data|control|status|reserved|u8`).
    pub msgtype: Option<&'a str>,
    /// Logical capture stream identifier (`streamid`, range/enum: `0..=255`).
    pub streamid: Option<u8>,
    /// Stream sequence counter (`seqno`, range/enum: `0..=65535`).
    pub seqno: Option<u16>,
    /// Capture module interface ID in data message header (`interfaceid`, range/enum: `0..=4294967295`).
    pub interfaceid: Option<u32>,
    /// 64-bit nanosecond hardware timestamp (`timestamp`, range/enum: `0..=u64::MAX`).
    pub timestamp: Option<u64>,
    /// Encapsulated automotive bus payload type (`msgpayloadtype`, range/enum: `can|canfd|lin|flexray|ethernet|analog|uart|u8`).
    pub msgpayloadtype: Option<&'a str>,
    /// Vendor extension ID (`vendorid`, range/enum: `0..=65535`).
    pub vendorid: Option<u16>,
    /// Data message header flags (`flags`, range/enum: `0..=65535`).
    pub flags: Option<u16>,
    /// Raw captured bus message payload bytes (`data`, range/enum: `0..=1460 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> AsamcmpSpec<'a> {
    /// Applies a single parsed `asamcmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("deviceid", FieldVal::U64(v)) => {
                self.deviceid = Some(u16::try_from(*v).map_err(|_| "deviceid out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u8::try_from(*v).map_err(|_| "streamid out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("interfaceid", FieldVal::U64(v)) => {
                self.interfaceid = Some(u32::try_from(*v).map_err(|_| "interfaceid out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("msgpayloadtype", FieldVal::Str(v)) => self.msgpayloadtype = Some(*v),
            ("vendorid", FieldVal::U64(v)) => {
                self.vendorid = Some(u16::try_from(*v).map_err(|_| "vendorid out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

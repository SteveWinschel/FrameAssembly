//! High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`) Abstract Syntax Tree definitions.
//!
//! Standard: IVI-6.1 HiSLIP 1.x/2.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HislipSpec<'a> {
    /// HiSLIP message type (0x00 Initialize) (`msgtype`, range/enum: `initialize|initresp|fatalerror|error|asyncinit|asyncinitresp|datalast|data|trigger|clear|lock|u8`).
    pub msgtype: Option<&'a str>,
    /// Message-specific control code byte (`ctrlcode`, range/enum: `0..=255`).
    pub ctrlcode: Option<u8>,
    /// HiSLIP client protocol version (high 16 bits of param) (`clientver`, range/enum: `0..=65535`).
    pub clientver: Option<u16>,
    /// Instrument vendor ID (low 16 bits of param) (`vendorid`, range/enum: `0..=65535`).
    pub vendorid: Option<u16>,
    /// Override full 32-bit message parameter (`param`, range/enum: `0..=4294967295`).
    pub param: Option<u32>,
    /// HiSLIP instrument sub-address payload (`subaddr`, range/enum: `0..=255 ASCII`).
    pub subaddr: Option<&'a str>,
    /// SCPI command/response payload string (`data`, range/enum: `0..=1400 ASCII`).
    pub data: Option<&'a str>,
    /// Binary measurement payload bytes (`hexdata`, range/enum: `0..=1400 bytes`).
    pub hexdata: Option<Vec<u8>>,
    /// 2-byte framing prologue (default HS) (`prologue`, range/enum: `2 ASCII`).
    pub prologue: Option<&'a str>,
    /// Message ID for Data/DataEnd messages (`msgid`, range/enum: `0..=4294967295`).
    pub msgid: Option<u32>,
}

impl<'a> HislipSpec<'a> {
    /// Applies a single parsed `hislip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("ctrlcode", FieldVal::U64(v)) => {
                self.ctrlcode = Some(u8::try_from(*v).map_err(|_| "ctrlcode out of range")?)
            }
            ("clientver", FieldVal::U64(v)) => {
                self.clientver = Some(u16::try_from(*v).map_err(|_| "clientver out of range")?)
            }
            ("vendorid", FieldVal::U64(v)) => {
                self.vendorid = Some(u16::try_from(*v).map_err(|_| "vendorid out of range")?)
            }
            ("param", FieldVal::U64(v)) => {
                self.param = Some(u32::try_from(*v).map_err(|_| "param out of range")?)
            }
            ("subaddr", FieldVal::Str(v)) => self.subaddr = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("hexdata", FieldVal::Bytes(v)) => self.hexdata = Some(v.clone()),
            ("prologue", FieldVal::Str(v)) => self.prologue = Some(*v),
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

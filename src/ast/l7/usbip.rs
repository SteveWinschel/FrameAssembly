//! Linux USB/IP Protocol (`usbip`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Linux USB/IP Protocol (`usbip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbipSpec<'a> {
    /// USB/IP protocol version (1.1.1) (`version`, range/enum: `0x0111`).
    pub version: Option<u16>,
    /// USB/IP OP code (0x8005=DEVLIST_REQ, 0x8003=IMPORT_REQ) (`operation`, range/enum: `0x0001..0x8005`).
    pub operation: Option<u16>,
    /// Operation status code (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// Optional USB bus ID (`busid`, range/enum: `32 bytes`).
    pub busid: Option<&'a str>,
    /// Device list or URB body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UsbipSpec<'a> {
    /// Applies a single parsed `usbip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("operation", FieldVal::U64(v)) => {
                self.operation = Some(u16::try_from(*v).map_err(|_| "operation out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("busid", FieldVal::Str(v)) => self.busid = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

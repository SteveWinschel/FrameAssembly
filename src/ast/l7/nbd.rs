//! Network Block Device (NBD) (`nbd`) Abstract Syntax Tree definitions.
//!
//! Standard: NBD Protocol Specification (IANA TCP 10809). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Network Block Device (NBD) (`nbd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NbdSpec<'a> {
    /// NBD phase/message format (`mode`, range/enum: `newstyle|oldstyle|option|request|reply`).
    pub mode: Option<&'a str>,
    /// Newstyle handshake flags (0x0001=FIXED_NEWSTYLE, 0x0002=NO_ZEROES) (`hsflags`, range/enum: `0..=65535`).
    pub hsflags: Option<u16>,
    /// Client option code (1=EXPORT_NAME, 6=INFO, 7=GO, 8=STRUCTURED_REPLY) (`optcode`, range/enum: `1..=10`).
    pub optcode: Option<u32>,
    /// Transmission command (0=READ, 1=WRITE, 2=DISC, 3=FLUSH, 4=TRIM) (`reqtype`, range/enum: `0..=7`).
    pub reqtype: Option<u16>,
    /// Command flags (bit 0=FUA, bit 1=NO_HOLE) (`cmdflags`, range/enum: `0..=65535`).
    pub cmdflags: Option<u16>,
    /// 64-bit request/reply cookie handle (`handle`, range/enum: `0..=18446744073709551615`).
    pub handle: Option<u64>,
    /// Byte offset into block device (`offset`, range/enum: `0..=18446744073709551615`).
    pub offset: Option<u64>,
    /// Block I/O length in bytes (`datalen`, range/enum: `0..=65536`).
    pub datalen: Option<u32>,
    /// Reply errno value (0=OK) (`error`, range/enum: `0..=65535`).
    pub error: Option<u32>,
    /// Export name string for option negotiation (`exportname`, range/enum: `0..255 UTF-8 chars`).
    pub exportname: Option<&'a str>,
    /// Optional raw write/read block bytes (`datahex`, range/enum: `0..1024 bytes hex`).
    pub datahex: Option<Vec<u8>>,
}

impl<'a> NbdSpec<'a> {
    /// Applies a single parsed `nbd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            ("hsflags", FieldVal::U64(v)) => {
                self.hsflags = Some(u16::try_from(*v).map_err(|_| "hsflags out of range")?)
            }
            ("optcode", FieldVal::U64(v)) => {
                self.optcode = Some(u32::try_from(*v).map_err(|_| "optcode out of range")?)
            }
            ("reqtype", FieldVal::U64(v)) => {
                self.reqtype = Some(u16::try_from(*v).map_err(|_| "reqtype out of range")?)
            }
            ("cmdflags", FieldVal::U64(v)) => {
                self.cmdflags = Some(u16::try_from(*v).map_err(|_| "cmdflags out of range")?)
            }
            ("handle", FieldVal::U64(v)) => self.handle = Some(*v),
            ("offset", FieldVal::U64(v)) => self.offset = Some(*v),
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u32::try_from(*v).map_err(|_| "datalen out of range")?)
            }
            ("error", FieldVal::U64(v)) => {
                self.error = Some(u32::try_from(*v).map_err(|_| "error out of range")?)
            }
            ("exportname", FieldVal::Str(v)) => self.exportname = Some(*v),
            ("datahex", FieldVal::Bytes(v)) => self.datahex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

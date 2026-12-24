//! Apple Data Stream Interface (DSI) (`dsi`) Abstract Syntax Tree definitions.
//!
//! Standard: Apple Filing Protocol Reference — DSI Framing (TCP 548). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apple Data Stream Interface (DSI) (`dsi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsiSpec {
    /// DSI flags (0=Request, 1=Reply) (`dsiflags`, range/enum: `0..=1`).
    pub dsiflags: Option<u8>,
    /// DSI command (1=CloseSession, 3=GetStatus, 4=OpenSession, 5=Tickle, 8=Attention) (`dsicmd`, range/enum: `1..=8`).
    pub dsicmd: Option<u8>,
    /// DSI request ID (`reqid`, range/enum: `0..=65535`).
    pub reqid: Option<u16>,
    /// Error code (reply) or write data offset (request) (`erroff`, range/enum: `0..=4294967295`).
    pub erroff: Option<u32>,
    /// Total data length following 16-byte DSI header (auto-computed if omitted) (`totallen`, range/enum: `0..=65536`).
    pub totallen: Option<u32>,
    /// Reserved header field (`reserved`, range/enum: `0..=4294967295`).
    pub reserved: Option<u32>,
    /// OpenSession attention quantum option (`attnquantum`, range/enum: `0..=1048576`).
    pub attnquantum: Option<u32>,
    /// OpenSession server quantum option (`serverquantum`, range/enum: `0..=1048576`).
    pub serverquantum: Option<u32>,
    /// Optional DSI option/status body (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
    /// Convenience flag setting dsiflags=1 (Reply) (`reply`, range/enum: `true|false`).
    pub reply: Option<bool>,
}

impl<'a> DsiSpec {
    /// Applies a single parsed `dsi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsiflags", FieldVal::U64(v)) => {
                self.dsiflags = Some(u8::try_from(*v).map_err(|_| "dsiflags out of range")?)
            }
            ("dsicmd", FieldVal::U64(v)) => {
                self.dsicmd = Some(u8::try_from(*v).map_err(|_| "dsicmd out of range")?)
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u16::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("erroff", FieldVal::U64(v)) => {
                self.erroff = Some(u32::try_from(*v).map_err(|_| "erroff out of range")?)
            }
            ("totallen", FieldVal::U64(v)) => {
                self.totallen = Some(u32::try_from(*v).map_err(|_| "totallen out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u32::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("attnquantum", FieldVal::U64(v)) => {
                self.attnquantum = Some(u32::try_from(*v).map_err(|_| "attnquantum out of range")?)
            }
            ("serverquantum", FieldVal::U64(v)) => {
                self.serverquantum =
                    Some(u32::try_from(*v).map_err(|_| "serverquantum out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            ("reply", FieldVal::Bool(v)) => self.reply = Some(*v),
            ("reply", FieldVal::Flag) => self.reply = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

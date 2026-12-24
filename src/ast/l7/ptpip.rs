//! Picture Transfer Protocol over IP (PTP/IP) (`ptpip`) Abstract Syntax Tree definitions.
//!
//! Standard: CIPA DC-005 / ISO 15740. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Picture Transfer Protocol over IP (PTP/IP) (`ptpip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PtpipSpec<'a> {
    /// 32-bit LE PTP/IP packet type (1=Init Command Request) (`pkttype`, range/enum: `initcmdreq|initcmdack|initevtreq|initevtack|initfail|cmdreq|cmdresp|startdata|data|enddata|event|proberesp|u32`).
    pub pkttype: Option<&'a str>,
    /// Initiator 128-bit GUID (`guid`, range/enum: `16 bytes`).
    pub guid: Option<Vec<u8>>,
    /// UTF-16LE encoded initiator host name (`hostname`, range/enum: `0..=64 UTF-8`).
    pub hostname: Option<&'a str>,
    /// Protocol version (0x00010000 = 1.0) (`version`, range/enum: `0..=4294967295`).
    pub version: Option<u32>,
    /// PTP session ID (`sessionid`, range/enum: `0..=4294967295`).
    pub sessionid: Option<u32>,
    /// Connection number for Init Event Request (`connnum`, range/enum: `0..=4294967295`).
    pub connnum: Option<u32>,
    /// PTP operation code (for cmdreq) (`opcode`, range/enum: `0..=65535`).
    pub opcode: Option<u16>,
    /// PTP transaction ID (`txid`, range/enum: `0..=4294967295`).
    pub txid: Option<u32>,
    /// Data phase info field (`dataphase`, range/enum: `0..=3`).
    pub dataphase: Option<u32>,
    /// Raw payload bytes for data/event frames (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PtpipSpec<'a> {
    /// Applies a single parsed `ptpip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::Str(v)) => self.pkttype = Some(*v),
            ("guid", FieldVal::Bytes(v)) => self.guid = Some(v.clone()),
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("connnum", FieldVal::U64(v)) => {
                self.connnum = Some(u32::try_from(*v).map_err(|_| "connnum out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u32::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("dataphase", FieldVal::U64(v)) => {
                self.dataphase = Some(u32::try_from(*v).map_err(|_| "dataphase out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

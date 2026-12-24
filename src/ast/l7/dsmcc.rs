//! MPEG DSM-CC (Digital Storage Media Command & Control) (`dsmcc`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 13818-6. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPEG DSM-CC (Digital Storage Media Command & Control) (`dsmcc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsmccSpec {
    /// Protocol discriminator (0x11 MPEG-2 DSM-CC) (`discriminator`, range/enum: `0..=255`).
    pub discriminator: Option<u8>,
    /// DSM-CC type (3=Download, 2=UN) (`dsctype`, range/enum: `1..=5`).
    pub dsctype: Option<u8>,
    /// Message ID (0x4000=UN/Download) (`msgid`, range/enum: `0..=65535`).
    pub msgid: Option<u16>,
    /// 32-bit transaction/download ID (`txid`, range/enum: `0..=4294967295`).
    pub txid: Option<u32>,
    /// Reserved byte (`reserved`, range/enum: `0..=255`).
    pub reserved: Option<u8>,
    /// Adaptation length byte (`adaptlen`, range/enum: `0..=255`).
    pub adaptlen: Option<u8>,
    /// DSM-CC message payload bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
    /// Carousel module ID (`moduleid`, range/enum: `0..=65535`).
    pub moduleid: Option<u16>,
    /// Carousel module version (`modulever`, range/enum: `0..=255`).
    pub modulever: Option<u8>,
    /// DownloadDataBlock block number (`blocknum`, range/enum: `0..=65535`).
    pub blocknum: Option<u16>,
}

impl<'a> DsmccSpec {
    /// Applies a single parsed `dsmcc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("discriminator", FieldVal::U64(v)) => {
                self.discriminator =
                    Some(u8::try_from(*v).map_err(|_| "discriminator out of range")?)
            }
            ("dsctype", FieldVal::U64(v)) => {
                self.dsctype = Some(u8::try_from(*v).map_err(|_| "dsctype out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u32::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("adaptlen", FieldVal::U64(v)) => {
                self.adaptlen = Some(u8::try_from(*v).map_err(|_| "adaptlen out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("moduleid", FieldVal::U64(v)) => {
                self.moduleid = Some(u16::try_from(*v).map_err(|_| "moduleid out of range")?)
            }
            ("modulever", FieldVal::U64(v)) => {
                self.modulever = Some(u8::try_from(*v).map_err(|_| "modulever out of range")?)
            }
            ("blocknum", FieldVal::U64(v)) => {
                self.blocknum = Some(u16::try_from(*v).map_err(|_| "blocknum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

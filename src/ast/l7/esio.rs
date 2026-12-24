//! SAIA Ether-S-I/O (`esio`) Abstract Syntax Tree definitions.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-I/O. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SAIA Ether-S-I/O (`esio`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EsioSpec {
    /// Telegram type ('1'=Data transfer, '2'=Status/Diag, 'esio.type'). (`tlgtype`, range/enum: `0..=65535`).
    pub tlgtype: Option<u16>,
    /// Protocol version ('esio.vers'). (`version`, range/enum: `0..=65535`).
    pub version: Option<u16>,
    /// Telegram length field in bytes ('esio.len'; auto-computed if omitted). (`esiolen`, range/enum: `0..=65535`).
    pub esiolen: Option<u16>,
    /// Transaction ID ('esio.transaction_id'). (`txid`, range/enum: `0..=65535`).
    pub txid: Option<u16>,
    /// Transfer header telegram ID ('esio.transfer.tlg_id'). (`tlgid`, range/enum: `0..=0xffffffff`).
    pub tlgid: Option<u32>,
    /// Source station ID ('esio.src_stn_id'). (`srcstation`, range/enum: `0..=0xffffffff`).
    pub srcstation: Option<u32>,
    /// Number of data transfers in frame ('esio.data.nbr'). (`nbrtransfers`, range/enum: `0..=255`).
    pub nbrtransfers: Option<u8>,
    /// Transfer header flags ('esio.data.flags'). (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// Per-block data transfer ID ('esio.data.transfer_id'). (`transferid`, range/enum: `0..=0xffffffff`).
    pub transferid: Option<u32>,
    /// Target RIO destination ID ('esio.data.destination_id'). (`dststation`, range/enum: `0..=0xffffffff`).
    pub dststation: Option<u32>,
    /// I/O block payload bytes ('esio.data'). (`iodata`, range/enum: `bytes`).
    pub iodata: Option<Vec<u8>>,
    /// Status telegram RIO status byte ('esio.sts.rio_sts'). (`riostatus`, range/enum: `0..=255`).
    pub riostatus: Option<u8>,
    /// Lost telegram counter ('esio.sts.rio_lost_tlg'). (`riolost`, range/enum: `0..=255`).
    pub riolost: Option<u8>,
}

impl<'a> EsioSpec {
    /// Applies a single parsed `esio` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tlgtype", FieldVal::U64(v)) => {
                self.tlgtype = Some(u16::try_from(*v).map_err(|_| "tlgtype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("esiolen", FieldVal::U64(v)) => {
                self.esiolen = Some(u16::try_from(*v).map_err(|_| "esiolen out of range")?)
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u16::try_from(*v).map_err(|_| "txid out of range")?)
            }
            ("tlgid", FieldVal::U64(v)) => {
                self.tlgid = Some(u32::try_from(*v).map_err(|_| "tlgid out of range")?)
            }
            ("srcstation", FieldVal::U64(v)) => {
                self.srcstation = Some(u32::try_from(*v).map_err(|_| "srcstation out of range")?)
            }
            ("nbrtransfers", FieldVal::U64(v)) => {
                self.nbrtransfers = Some(u8::try_from(*v).map_err(|_| "nbrtransfers out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("transferid", FieldVal::U64(v)) => {
                self.transferid = Some(u32::try_from(*v).map_err(|_| "transferid out of range")?)
            }
            ("dststation", FieldVal::U64(v)) => {
                self.dststation = Some(u32::try_from(*v).map_err(|_| "dststation out of range")?)
            }
            ("iodata", FieldVal::Bytes(v)) => self.iodata = Some(v.clone()),
            ("riostatus", FieldVal::U64(v)) => {
                self.riostatus = Some(u8::try_from(*v).map_err(|_| "riostatus out of range")?)
            }
            ("riolost", FieldVal::U64(v)) => {
                self.riolost = Some(u8::try_from(*v).map_err(|_| "riolost out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

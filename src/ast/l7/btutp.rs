//! uTorrent Transport Protocol (uTP) (`btutp`) Abstract Syntax Tree definitions.
//!
//! Standard: BEP 29 uTorrent Transport Protocol (uTP over UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// uTorrent Transport Protocol (uTP) (`btutp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BtutpSpec {
    /// 0=DATA, 1=FIN, 2=STATE, 3=RESET, 4=SYN (`utptype`, range/enum: `0..4`).
    pub utptype: Option<u8>,
    /// BEP 29 version nibble (1) (`ver`, range/enum: `1..1`).
    pub ver: Option<u8>,
    /// Next extension type (0=none, 1=SACK) (`ext`, range/enum: `0..2`).
    pub ext: Option<u8>,
    /// uTP connection identifier (`connid`, range/enum: `0..65535`).
    pub connid: Option<u16>,
    /// Timestamp microseconds (`tsus`, range/enum: `0..4294967295`).
    pub tsus: Option<u32>,
    /// Timestamp difference microseconds (`tsdiffus`, range/enum: `0..4294967295`).
    pub tsdiffus: Option<u32>,
    /// Receive window size (bytes) (`wndsize`, range/enum: `0..4294967295`).
    pub wndsize: Option<u32>,
    /// Packet sequence number (`seqnr`, range/enum: `0..65535`).
    pub seqnr: Option<u16>,
    /// Acknowledgment sequence number (`acknr`, range/enum: `0..65535`).
    pub acknr: Option<u16>,
    /// Stream data payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> BtutpSpec {
    /// Applies a single parsed `btutp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("utptype", FieldVal::U64(v)) => {
                self.utptype = Some(u8::try_from(*v).map_err(|_| "utptype out of range")?);
            }
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("ext", FieldVal::U64(v)) => {
                self.ext = Some(u8::try_from(*v).map_err(|_| "ext out of range")?);
            }
            ("connid", FieldVal::U64(v)) => {
                self.connid = Some(u16::try_from(*v).map_err(|_| "connid out of range")?);
            }
            ("tsus", FieldVal::U64(v)) => {
                self.tsus = Some(u32::try_from(*v).map_err(|_| "tsus out of range")?);
            }
            ("tsdiffus", FieldVal::U64(v)) => {
                self.tsdiffus = Some(u32::try_from(*v).map_err(|_| "tsdiffus out of range")?);
            }
            ("wndsize", FieldVal::U64(v)) => {
                self.wndsize = Some(u32::try_from(*v).map_err(|_| "wndsize out of range")?);
            }
            ("seqnr", FieldVal::U64(v)) => {
                self.seqnr = Some(u16::try_from(*v).map_err(|_| "seqnr out of range")?);
            }
            ("acknr", FieldVal::U64(v)) => {
                self.acknr = Some(u16::try_from(*v).map_err(|_| "acknr out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

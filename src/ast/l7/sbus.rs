//! SAIA Ether-S-Bus (`sbus`) Abstract Syntax Tree definitions.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-Bus (PG5/PCD). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// SAIA Ether-S-Bus (`sbus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SbusSpec {
    /// Ether-S-Bus wrapper version ('sbus.vers'; default 1 avoids PANA heuristic collision). (`version`, range/enum: `0..=1`).
    pub version: Option<u8>,
    /// Sub-protocol type ('sbus.proto'). (`proto`, range/enum: `0..=255`).
    pub proto: Option<u8>,
    /// Telegram sequence counter ('sbus.seq'). (`seqnum`, range/enum: `0..=65535`).
    pub seqnum: Option<u16>,
    /// Telegram attribute ('0'=Request, '1'=Response, '2'=ACK/NAK, 'sbus.att'). (`attr`, range/enum: `0..=2`).
    pub attr: Option<u8>,
    /// Destination PCD S-Bus station address ('sbus.destination'). (`dstaddr`, range/enum: `0..=255`).
    pub dstaddr: Option<u8>,
    /// S-Bus command code ('0x00'=RdCnt, '0x02'=RdFlg, '0x06'=RdReg, 'sbus.cmd'). (`cmd`, range/enum: `0..=255`).
    pub cmd: Option<u8>,
    /// Optional command extension byte ('sbus.cmd_extn'). (`cmdext`, range/enum: `0..=255`).
    pub cmdext: Option<u8>,
    /// Read element count minus 1 ('sbus.rcount'). (`rcount`, range/enum: `0..=255`).
    pub rcount: Option<u8>,
    /// Write element count minus 1 ('sbus.wcount'). (`wcount`, range/enum: `0..=255`).
    pub wcount: Option<u8>,
    /// IOF/Register/Counter/Timer base address ('sbus.addr_IOF'/'sbus.addr_RTC'). (`baseaddr`, range/enum: `0..=65535`).
    pub baseaddr: Option<u16>,
    /// DB/Block type for block commands ('sbus.block_type'). (`blocktype`, range/enum: `0..=255`).
    pub blocktype: Option<u8>,
    /// DB/Block number ('sbus.block_nr'). (`blocknr`, range/enum: `0..=65535`).
    pub blocknr: Option<u16>,
    /// ACK/NAK response status ('sbus.nakcode'). (`nakcode`, range/enum: `0..=65535`).
    pub nakcode: Option<u16>,
    /// Flip trailing CRC-16/XMODEM checksum for negative testing. (`badcrc`, range/enum: `bool`).
    pub badcrc: Option<bool>,
}

impl<'a> SbusSpec {
    /// Applies a single parsed `sbus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("attr", FieldVal::U64(v)) => {
                self.attr = Some(u8::try_from(*v).map_err(|_| "attr out of range")?)
            }
            ("dstaddr", FieldVal::U64(v)) => {
                self.dstaddr = Some(u8::try_from(*v).map_err(|_| "dstaddr out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("cmdext", FieldVal::U64(v)) => {
                self.cmdext = Some(u8::try_from(*v).map_err(|_| "cmdext out of range")?)
            }
            ("rcount", FieldVal::U64(v)) => {
                self.rcount = Some(u8::try_from(*v).map_err(|_| "rcount out of range")?)
            }
            ("wcount", FieldVal::U64(v)) => {
                self.wcount = Some(u8::try_from(*v).map_err(|_| "wcount out of range")?)
            }
            ("baseaddr", FieldVal::U64(v)) => {
                self.baseaddr = Some(u16::try_from(*v).map_err(|_| "baseaddr out of range")?)
            }
            ("blocktype", FieldVal::U64(v)) => {
                self.blocktype = Some(u8::try_from(*v).map_err(|_| "blocktype out of range")?)
            }
            ("blocknr", FieldVal::U64(v)) => {
                self.blocknr = Some(u16::try_from(*v).map_err(|_| "blocknr out of range")?)
            }
            ("nakcode", FieldVal::U64(v)) => {
                self.nakcode = Some(u16::try_from(*v).map_err(|_| "nakcode out of range")?)
            }
            ("badcrc", FieldVal::Bool(v)) => self.badcrc = Some(*v),
            ("badcrc", FieldVal::Flag) => self.badcrc = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

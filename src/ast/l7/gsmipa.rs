//! Osmocom ip.access A-bis Multiplex (`gsmipa`) Abstract Syntax Tree definitions.
//!
//! Standard: Osmocom / ip.access A-bis/IP. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Osmocom ip.access A-bis Multiplex (`gsmipa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GsmipaSpec<'a> {
    /// CCM stream 0xFE, message 0x01 (PING) (`ping`, range/enum: `bool`).
    pub ping: bool,
    /// CCM stream 0xFE, message 0x02 (PONG) (`pong`, range/enum: `bool`).
    pub pong: bool,
    /// CCM stream 0xFE, message 0x04 (ID_GET) (`idget`, range/enum: `bool`).
    pub idget: bool,
    /// CCM stream 0xFE, message 0x05 (ID_RESP) (`idresp`, range/enum: `bool`).
    pub idresp: bool,
    /// CCM stream 0xFE, message 0x06 (ID_ACK) (`idack`, range/enum: `bool`).
    pub idack: bool,
    /// Set IPA stream ID 0x00 (RSL) (`rsl`, range/enum: `bool`).
    pub rsl: bool,
    /// Set IPA stream ID 0xFF (OML) (`oml`, range/enum: `bool`).
    pub oml: bool,
    /// Set IPA stream ID 0xEE (Osmocom extension) (`osmoext`, range/enum: `bool`).
    pub osmoext: bool,
    /// Set IPA stream ID 0xFD (SCCP/BSSAP) (`sccp`, range/enum: `bool`).
    pub sccp: bool,
    /// 1-byte IPA protocol stream identifier (`streamid`, range/enum: `0..255`).
    pub streamid: Option<u8>,
    /// 1-byte ip.access CCM message type (`ccmtype`, range/enum: `0..255`).
    pub ccmtype: Option<u8>,
    /// Optional extension byte when streamid=0xEE (e.g. 0x05=GSUP) (`extproto`, range/enum: `0..255`).
    pub extproto: Option<u8>,
    /// Unit Name tag for ID_RESP (`unitname`, range/enum: `ASCII`).
    pub unitname: Option<&'a str>,
    /// BTS Serial Number tag for ID_RESP (`serialnum`, range/enum: `ASCII`).
    pub serialnum: Option<&'a str>,
}

impl<'a> GsmipaSpec<'a> {
    /// Applies a single parsed `gsmipa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ping", FieldVal::Flag) => self.ping = true,
            ("pong", FieldVal::Flag) => self.pong = true,
            ("idget", FieldVal::Flag) => self.idget = true,
            ("idresp", FieldVal::Flag) => self.idresp = true,
            ("idack", FieldVal::Flag) => self.idack = true,
            ("rsl", FieldVal::Flag) => self.rsl = true,
            ("oml", FieldVal::Flag) => self.oml = true,
            ("osmoext", FieldVal::Flag) => self.osmoext = true,
            ("sccp", FieldVal::Flag) => self.sccp = true,
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u8::try_from(*v).map_err(|_| "streamid out of range")?)
            }
            ("ccmtype", FieldVal::U64(v)) => {
                self.ccmtype = Some(u8::try_from(*v).map_err(|_| "ccmtype out of range")?)
            }
            ("extproto", FieldVal::U64(v)) => {
                self.extproto = Some(u8::try_from(*v).map_err(|_| "extproto out of range")?)
            }
            ("unitname", FieldVal::Str(v)) => self.unitname = Some(*v),
            ("serialnum", FieldVal::Str(v)) => self.serialnum = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

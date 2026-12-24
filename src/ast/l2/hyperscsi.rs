//! HyperSCSI (SCSI over Ethernet) (`hyperscsi`) Abstract Syntax Tree definitions.
//!
//! Standard: HyperSCSI Protocol Spec (IEEE EtherType 0x889A). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// HyperSCSI (SCSI over Ethernet) (`hyperscsi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HyperscsiSpec {
    /// HyperSCSI protocol version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// HyperSCSI command (0x00=CDBReq, 0x01=Data, 0x02=Status, ...) (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Command transaction tag (`tag`, range/enum: `0..65535`).
    pub tag: Option<u16>,
    /// Fragment number (`fragno`, range/enum: `0..255`).
    pub fragno: Option<u8>,
    /// Last fragment indicator (`lastfrag`, range/enum: `bool`).
    pub lastfrag: Option<bool>,
    /// Target device ID (`devid`, range/enum: `0..255`).
    pub devid: Option<u8>,
    /// Target SCSI LUN (`lun`, range/enum: `0..255`).
    pub lun: Option<u8>,
    /// Payload length (`paylen`, range/enum: `0..1492`).
    pub paylen: Option<u16>,
    /// SCSI status code (`status`, range/enum: `0..255`).
    pub status: Option<u8>,
    /// Trailing pad bytes (`padlen`, range/enum: `0..255`).
    pub padlen: Option<u8>,
}

impl<'a> HyperscsiSpec {
    /// Applies a single parsed `hyperscsi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u16::try_from(*v).map_err(|_| "tag out of range")?)
            }
            ("fragno", FieldVal::U64(v)) => {
                self.fragno = Some(u8::try_from(*v).map_err(|_| "fragno out of range")?)
            }
            ("lastfrag", FieldVal::Bool(v)) => self.lastfrag = Some(*v),
            ("lastfrag", FieldVal::Flag) => self.lastfrag = Some(true),
            ("devid", FieldVal::U64(v)) => {
                self.devid = Some(u8::try_from(*v).map_err(|_| "devid out of range")?)
            }
            ("lun", FieldVal::U64(v)) => {
                self.lun = Some(u8::try_from(*v).map_err(|_| "lun out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

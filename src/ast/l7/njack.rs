//! 3Com Network Jack (NJ200) (`njack`) Abstract Syntax Tree definitions.
//!
//! Standard: 3Com Network Jack NJ200. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3Com Network Jack (NJ200) (`njack`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NjackSpec<'a> {
    /// Magic identifier (default NJ200) (`magic`, range/enum: `5 ASCII`).
    pub magic: Option<&'a str>,
    /// Message type byte (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Optional TLV type (`tlvtype`, range/enum: `0..=255`).
    pub tlvtype: Option<u8>,
    /// Optional TLV length (`tlvlen`, range/enum: `0..=200`).
    pub tlvlen: Option<u8>,
    /// Raw TLV data bytes (`tlvdata`, range/enum: `0..=256 bytes`).
    pub tlvdata: Option<Vec<u8>>,
    /// Optional device name TLV helper (`devname`, range/enum: `0..=64 ASCII`).
    pub devname: Option<&'a str>,
    /// Optional firmware version TLV helper (`version`, range/enum: `0..=16 ASCII`).
    pub version: Option<&'a str>,
    /// Optional switch port index (`portidx`, range/enum: `0..=16`).
    pub portidx: Option<u8>,
    /// Optional VLAN ID TLV helper (`vlanid`, range/enum: `0..=4095`).
    pub vlanid: Option<u16>,
    /// Optional status flags (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
}

impl<'a> NjackSpec<'a> {
    /// Applies a single parsed `njack` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("tlvtype", FieldVal::U64(v)) => {
                self.tlvtype = Some(u8::try_from(*v).map_err(|_| "tlvtype out of range")?)
            }
            ("tlvlen", FieldVal::U64(v)) => {
                self.tlvlen = Some(u8::try_from(*v).map_err(|_| "tlvlen out of range")?)
            }
            ("tlvdata", FieldVal::Bytes(v)) => self.tlvdata = Some(v.clone()),
            ("devname", FieldVal::Str(v)) => self.devname = Some(*v),
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("portidx", FieldVal::U64(v)) => {
                self.portidx = Some(u8::try_from(*v).map_err(|_| "portidx out of range")?)
            }
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

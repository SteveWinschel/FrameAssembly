//! Wi-Fi Device Provisioning Protocol (`dpp`) Abstract Syntax Tree definitions.
//!
//! Standard: Wi-Fi Alliance Easy Connect / DPP TCP (port 7871). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Wi-Fi Device Provisioning Protocol (`dpp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DppSpec<'a> {
    /// DPP TCP PDU action type ('dpp.tcp.action_type'). (`actiontype`, range/enum: `0..=255`).
    pub actiontype: Option<u8>,
    /// DPP status byte ('dpp.status'). (`status`, range/enum: `0..=255`).
    pub status: Option<u8>,
    /// Transaction ID ('dpp.trans_id'). (`transid`, range/enum: `0..=255`).
    pub transid: Option<u8>,
    /// DPP protocol version ('dpp.protocol_version'). (`protocolver`, range/enum: `0..=255`).
    pub protocolver: Option<u8>,
    /// DPP capabilities bitmask ('dpp.capabilities'). (`capabilities`, range/enum: `0..=255`).
    pub capabilities: Option<u8>,
    /// Operating class ('dpp.operating_class'). (`opclass`, range/enum: `0..=255`).
    pub opclass: Option<u8>,
    /// Wi-Fi channel ('dpp.channel'). (`channel`, range/enum: `0..=255`).
    pub channel: Option<u8>,
    /// Finite cyclic group ('19'=P-256, 'dpp.finite_cyclic_group'). (`group`, range/enum: `0..=65535`).
    pub group: Option<u16>,
    /// PKEX code identifier ('dpp.code_identifier'). (`codeid`, range/enum: `string`).
    pub codeid: Option<&'a str>,
    /// Optional DPP TLV attributes ('dpp.ie.attr_id'/data). (`attrs`, range/enum: `bytes`).
    pub attrs: Option<Vec<u8>>,
}

impl<'a> DppSpec<'a> {
    /// Applies a single parsed `dpp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("actiontype", FieldVal::U64(v)) => {
                self.actiontype = Some(u8::try_from(*v).map_err(|_| "actiontype out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("transid", FieldVal::U64(v)) => {
                self.transid = Some(u8::try_from(*v).map_err(|_| "transid out of range")?)
            }
            ("protocolver", FieldVal::U64(v)) => {
                self.protocolver = Some(u8::try_from(*v).map_err(|_| "protocolver out of range")?)
            }
            ("capabilities", FieldVal::U64(v)) => {
                self.capabilities = Some(u8::try_from(*v).map_err(|_| "capabilities out of range")?)
            }
            ("opclass", FieldVal::U64(v)) => {
                self.opclass = Some(u8::try_from(*v).map_err(|_| "opclass out of range")?)
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?)
            }
            ("group", FieldVal::U64(v)) => {
                self.group = Some(u16::try_from(*v).map_err(|_| "group out of range")?)
            }
            ("codeid", FieldVal::Str(v)) => self.codeid = Some(*v),
            ("attrs", FieldVal::Bytes(v)) => self.attrs = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! SAP RFC / Gateway Protocol (`saprfc`) Abstract Syntax Tree definitions.
//!
//! Standard: SAP Gateway / Remote Function Call (RFC/CPIC). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// SAP RFC / Gateway Protocol (`saprfc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SaprfcSpec<'a> {
    /// SAP RFC gateway protocol version (`version`, range/enum: `1..=3`).
    pub version: Option<u8>,
    /// Gateway request type (1=GW_CHECK_GATEWAY, 2=GW_CONNECT_GWWP, 3=GW_NORMAL_CLIENT, 7=GW_SEND_CMD) (`reqtype`, range/enum: `0..=255`).
    pub reqtype: Option<u8>,
    /// Client/gateway IPv4 address field (`address`, range/enum: `IPv4 address`).
    pub address: Option<IpAddr>,
    /// Cancel flag (`cancel`, range/enum: `0..=1`).
    pub cancel: Option<u8>,
    /// SNA/CPIC Logical Unit name (`lu`, range/enum: `0..8 ASCII chars`).
    pub lu: Option<&'a str>,
    /// Transaction Program (TP) name (`tp`, range/enum: `0..64 ASCII chars`).
    pub tp: Option<&'a str>,
    /// 8-byte conversation ID (`convid`, range/enum: `0..8 ASCII chars`).
    pub convid: Option<&'a str>,
    /// Gateway command code (`cmdapp`, range/enum: `0..=255`).
    pub cmdapp: Option<u8>,
    /// Raw CPIC/RFC parameter payload (`params`, range/enum: `0..1024 bytes hex`).
    pub params: Option<Vec<u8>>,
    /// Gateway info bitmask (`info`, range/enum: `0..=255`).
    pub info: Option<u8>,
    /// Return/error code for gateway replies (`errcode`, range/enum: `0..=4294967295`).
    pub errcode: Option<u32>,
}

impl<'a> SaprfcSpec<'a> {
    /// Applies a single parsed `saprfc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reqtype", FieldVal::U64(v)) => {
                self.reqtype = Some(u8::try_from(*v).map_err(|_| "reqtype out of range")?)
            }
            ("address", FieldVal::Ip(v)) => self.address = Some(*v),
            ("cancel", FieldVal::U64(v)) => {
                self.cancel = Some(u8::try_from(*v).map_err(|_| "cancel out of range")?)
            }
            ("lu", FieldVal::Str(v)) => self.lu = Some(*v),
            ("tp", FieldVal::Str(v)) => self.tp = Some(*v),
            ("convid", FieldVal::Str(v)) => self.convid = Some(*v),
            ("cmdapp", FieldVal::U64(v)) => {
                self.cmdapp = Some(u8::try_from(*v).map_err(|_| "cmdapp out of range")?)
            }
            ("params", FieldVal::Bytes(v)) => self.params = Some(v.clone()),
            ("info", FieldVal::U64(v)) => {
                self.info = Some(u8::try_from(*v).map_err(|_| "info out of range")?)
            }
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u32::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

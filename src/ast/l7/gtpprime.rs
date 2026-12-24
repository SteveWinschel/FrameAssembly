//! GPRS Tunneling Protocol Prime (`gtpprime`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 32.295. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// GPRS Tunneling Protocol Prime (`gtpprime`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GtpprimeSpec {
    /// Message type 1 (Echo Request) (`echorequest`, range/enum: `bool`).
    pub echorequest: bool,
    /// Message type 2 (Echo Response) (`echoreply`, range/enum: `bool`).
    pub echoreply: bool,
    /// Message type 3 (Version Not Supported) (`versionnotsup`, range/enum: `bool`).
    pub versionnotsup: bool,
    /// Message type 4 (Node Alive Request) (`nodealive`, range/enum: `bool`).
    pub nodealive: bool,
    /// Message type 5 (Node Alive Response) (`nodealiveresp`, range/enum: `bool`).
    pub nodealiveresp: bool,
    /// Message type 6 (Redirection Request) (`redirectreq`, range/enum: `bool`).
    pub redirectreq: bool,
    /// Message type 7 (Redirection Response) (`redirectresp`, range/enum: `bool`).
    pub redirectresp: bool,
    /// Message type 240 (Data Record Transfer Request) (`datarecordreq`, range/enum: `bool`).
    pub datarecordreq: bool,
    /// Message type 241 (Data Record Transfer Response) (`datarecordresp`, range/enum: `bool`).
    pub datarecordresp: bool,
    /// 3-bit GTP' version field (`version`, range/enum: `0..2`).
    pub version: Option<u8>,
    /// Raw first octet flags (PT=0) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// GTP' message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// 16-bit sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Node Address IE (type 133) for Node Alive (`nodeaddr`, range/enum: `IPv4`).
    pub nodeaddr: Option<IpAddr>,
    /// Cause IE (type 1) value (`cause`, range/enum: `0..255`).
    pub cause: Option<u8>,
}

impl<'a> GtpprimeSpec {
    /// Applies a single parsed `gtpprime` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("echorequest", FieldVal::Flag) => self.echorequest = true,
            ("echoreply", FieldVal::Flag) => self.echoreply = true,
            ("versionnotsup", FieldVal::Flag) => self.versionnotsup = true,
            ("nodealive", FieldVal::Flag) => self.nodealive = true,
            ("nodealiveresp", FieldVal::Flag) => self.nodealiveresp = true,
            ("redirectreq", FieldVal::Flag) => self.redirectreq = true,
            ("redirectresp", FieldVal::Flag) => self.redirectresp = true,
            ("datarecordreq", FieldVal::Flag) => self.datarecordreq = true,
            ("datarecordresp", FieldVal::Flag) => self.datarecordresp = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("nodeaddr", FieldVal::Ip(v)) => self.nodeaddr = Some(*v),
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

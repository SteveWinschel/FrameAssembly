//! Gadu-Gadu IM Protocol (`gadugadu`) Abstract Syntax Tree definitions.
//!
//! Standard: Gadu-Gadu Binary Protocol (TCP 8074). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Gadu-Gadu IM Protocol (`gadugadu`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GadugaduSpec<'a> {
    /// Packet type ('0x0015'=GG_LOGIN60, 'gadu-gadu.send'/'recv'). (`pkttype`, range/enum: `0..=0xffffffff`).
    pub pkttype: Option<u32>,
    /// Client UIN ('gadu-gadu.login.uin'). (`uin`, range/enum: `0..=0xffffffff`).
    pub uin: Option<u32>,
    /// Login hash algorithm ('gadu-gadu.login.hash_type'). (`hashtype`, range/enum: `1..=2`).
    pub hashtype: Option<u8>,
    /// Login hash bytes ('gadu-gadu.login.hash'). (`loginhash`, range/enum: `bytes`).
    pub loginhash: Option<Vec<u8>>,
    /// Client presence status ('gadu-gadu.login.status'). (`clientstatus`, range/enum: `0..=0xffffffff`).
    pub clientstatus: Option<u32>,
    /// Client protocol version ('gadu-gadu.login.protocol'). (`clientproto`, range/enum: `0..=0xffffffff`).
    pub clientproto: Option<u32>,
    /// Client version string ('gadu-gadu.login.version'). (`clientver`, range/enum: `string`).
    pub clientver: Option<&'a str>,
    /// Client local IP ('gadu-gadu.login.local_ip'). (`localip`, range/enum: `IPv4`).
    pub localip: Option<IpAddr>,
    /// Client local port ('gadu-gadu.login.local_port'). (`localport`, range/enum: `0..=65535`).
    pub localport: Option<u16>,
    /// Message sequence number ('gadu-gadu.msg.seq'). (`msgseq`, range/enum: `0..=0xffffffff`).
    pub msgseq: Option<u32>,
    /// Chat message text ('gadu-gadu.msg.text'). (`msgtext`, range/enum: `string`).
    pub msgtext: Option<&'a str>,
}

impl<'a> GadugaduSpec<'a> {
    /// Applies a single parsed `gadugadu` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u32::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("uin", FieldVal::U64(v)) => {
                self.uin = Some(u32::try_from(*v).map_err(|_| "uin out of range")?)
            }
            ("hashtype", FieldVal::U64(v)) => {
                self.hashtype = Some(u8::try_from(*v).map_err(|_| "hashtype out of range")?)
            }
            ("loginhash", FieldVal::Bytes(v)) => self.loginhash = Some(v.clone()),
            ("clientstatus", FieldVal::U64(v)) => {
                self.clientstatus =
                    Some(u32::try_from(*v).map_err(|_| "clientstatus out of range")?)
            }
            ("clientproto", FieldVal::U64(v)) => {
                self.clientproto = Some(u32::try_from(*v).map_err(|_| "clientproto out of range")?)
            }
            ("clientver", FieldVal::Str(v)) => self.clientver = Some(*v),
            ("localip", FieldVal::Ip(v)) => self.localip = Some(*v),
            ("localport", FieldVal::U64(v)) => {
                self.localport = Some(u16::try_from(*v).map_err(|_| "localport out of range")?)
            }
            ("msgseq", FieldVal::U64(v)) => {
                self.msgseq = Some(u32::try_from(*v).map_err(|_| "msgseq out of range")?)
            }
            ("msgtext", FieldVal::Str(v)) => self.msgtext = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

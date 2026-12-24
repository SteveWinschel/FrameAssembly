//! Train Realtime Data Protocol (`trdp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61375-2-3 (TCN TRDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Train Realtime Data Protocol (`trdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrdpSpec<'a> {
    /// Telegram sequence counter ('trdp.seq'). (`seqnum`, range/enum: `0..=0xffffffff`).
    pub seqnum: Option<u32>,
    /// TRDP protocol version ('0x0100'=1.0, 'trdp.ver'). (`version`, range/enum: `0x0000..=0xffff`).
    pub version: Option<u16>,
    /// 2-byte message type ('Pd'=0x5064 default, 'trdp.msgtype'). (`msgtype`, range/enum: `pd|pr|pp|pe|mn|mr|mp|mq|mc|me`).
    pub msgtype: Option<&'a str>,
    /// Communication identifier ('trdp.comid'). (`comid`, range/enum: `0..=0xffffffff`).
    pub comid: Option<u32>,
    /// ETB topography counter ('trdp.etb_topo'). (`etbtopo`, range/enum: `0..=0xffffffff`).
    pub etbtopo: Option<u32>,
    /// Operational train topography counter ('trdp.oper_topo'). (`opertopo`, range/enum: `0..=0xffffffff`).
    pub opertopo: Option<u32>,
    /// PD reply ComId ('trdp.reply_comid'). (`replycomid`, range/enum: `0..=0xffffffff`).
    pub replycomid: Option<u32>,
    /// PD reply IPv4 address ('trdp.reply_ipaddr'). (`replyip`, range/enum: `IPv4`).
    pub replyip: Option<IpAddr>,
    /// MD reply status indication ('trdp.reply_status'). (`replystatus`, range/enum: `i32`).
    pub replystatus: Option<i32>,
    /// MD 16-byte session UUID ('trdp.session_id'). (`sessionid`, range/enum: `16 bytes`).
    pub sessionid: Option<Vec<u8>>,
    /// MD reply timeout in microseconds ('trdp.reply_timeout'). (`replytimeout`, range/enum: `0..=0xffffffff`).
    pub replytimeout: Option<u32>,
    /// MD source URI ('trdp.source_uri'). (`srcuri`, range/enum: `max 32B ASCII`).
    pub srcuri: Option<&'a str>,
    /// MD destination URI ('trdp.dest_uri'). (`dsturi`, range/enum: `max 32B ASCII`).
    pub dsturi: Option<&'a str>,
    /// Application dataset bytes (4-byte padded). (`dataset`, range/enum: `bytes`).
    pub dataset: Option<Vec<u8>>,
    /// Corrupt TRDP header IEEE CRC-32 FCS for negative testing. (`badheaderfcs`, range/enum: `bool`).
    pub badheaderfcs: Option<bool>,
}

impl<'a> TrdpSpec<'a> {
    /// Applies a single parsed `trdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("comid", FieldVal::U64(v)) => {
                self.comid = Some(u32::try_from(*v).map_err(|_| "comid out of range")?)
            }
            ("etbtopo", FieldVal::U64(v)) => {
                self.etbtopo = Some(u32::try_from(*v).map_err(|_| "etbtopo out of range")?)
            }
            ("opertopo", FieldVal::U64(v)) => {
                self.opertopo = Some(u32::try_from(*v).map_err(|_| "opertopo out of range")?)
            }
            ("replycomid", FieldVal::U64(v)) => {
                self.replycomid = Some(u32::try_from(*v).map_err(|_| "replycomid out of range")?)
            }
            ("replyip", FieldVal::Ip(v)) => self.replyip = Some(*v),
            ("replystatus", FieldVal::I64(v)) => {
                self.replystatus = Some(i32::try_from(*v).map_err(|_| "replystatus out of range")?)
            }
            ("sessionid", FieldVal::Bytes(v)) => self.sessionid = Some(v.clone()),
            ("replytimeout", FieldVal::U64(v)) => {
                self.replytimeout =
                    Some(u32::try_from(*v).map_err(|_| "replytimeout out of range")?)
            }
            ("srcuri", FieldVal::Str(v)) => self.srcuri = Some(*v),
            ("dsturi", FieldVal::Str(v)) => self.dsturi = Some(*v),
            ("dataset", FieldVal::Bytes(v)) => self.dataset = Some(v.clone()),
            ("badheaderfcs", FieldVal::Bool(v)) => self.badheaderfcs = Some(*v),
            ("badheaderfcs", FieldVal::Flag) => self.badheaderfcs = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

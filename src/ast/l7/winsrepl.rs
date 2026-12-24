//! WINS Replication Protocol (`winsrepl`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft (MS-WINSRA) (TCP 42). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// WINS Replication Protocol (`winsrepl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WinsreplSpec<'a> {
    /// Message size excluding 4-byte size prefix (`wrsize`, range/enum: `20..65535`).
    pub wrsize: Option<u32>,
    /// WINS-R opcode word (0x7800=start_assoc_req) (`wrop`, range/enum: `0x7800..0x7804`).
    pub wrop: Option<u32>,
    /// Association context handle (`assocctx`, range/enum: `0..4294967295`).
    pub assocctx: Option<u32>,
    /// WINS-R message type (`msgtype`, range/enum: `0..3`).
    pub msgtype: Option<u32>,
    /// Replication minor version (`minorver`, range/enum: `0..65535`).
    pub minorver: Option<u16>,
    /// Replication major version (`majorver`, range/enum: `0..65535`).
    pub majorver: Option<u16>,
    /// Replication sub-message (0=table_req, 1=table_resp, 2=send_entries_req, 3=send_entries_resp, 4=update_notify) (`repmsg`, range/enum: `0..10`).
    pub repmsg: Option<u8>,
    /// WINS owner server IPv4 address (`ownerip`, range/enum: `ipv4`).
    pub ownerip: Option<IpAddr>,
    /// Highest version ID (`maxver`, range/enum: `0..18446744073709551615`).
    pub maxver: Option<u64>,
    /// Lowest version ID (`minver`, range/enum: `0..18446744073709551615`).
    pub minver: Option<u64>,
    /// Replicated NetBIOS record name (`nbname`, range/enum: `utf8`).
    pub nbname: Option<&'a str>,
    /// Replicated NetBIOS record IPv4 (`recordip`, range/enum: `ipv4`).
    pub recordip: Option<IpAddr>,
}

impl<'a> WinsreplSpec<'a> {
    /// Applies a single parsed `winsrepl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("wrsize", FieldVal::U64(v)) => {
                self.wrsize = Some(u32::try_from(*v).map_err(|_| "wrsize out of range")?)
            }
            ("wrop", FieldVal::U64(v)) => {
                self.wrop = Some(u32::try_from(*v).map_err(|_| "wrop out of range")?)
            }
            ("assocctx", FieldVal::U64(v)) => {
                self.assocctx = Some(u32::try_from(*v).map_err(|_| "assocctx out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u16::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u16::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("repmsg", FieldVal::U64(v)) => {
                self.repmsg = Some(u8::try_from(*v).map_err(|_| "repmsg out of range")?)
            }
            ("ownerip", FieldVal::Ip(v)) => self.ownerip = Some(*v),
            ("maxver", FieldVal::U64(v)) => self.maxver = Some(*v),
            ("minver", FieldVal::U64(v)) => self.minver = Some(*v),
            ("nbname", FieldVal::Str(v)) => self.nbname = Some(*v),
            ("recordip", FieldVal::Ip(v)) => self.recordip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

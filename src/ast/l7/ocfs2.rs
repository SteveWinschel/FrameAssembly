//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Oracle Cluster File System 2 (O2NET) (`ocfs2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ocfs2Spec {
    /// O2NET magic (MSG/STATUS/KEEP) (`magic`, range/enum: `0xfa55|0xfa57|0xfa58`).
    pub magic: Option<u16>,
    /// Payload length (`datalen`, range/enum: `0..4096`).
    pub datalen: Option<u16>,
    /// OCFS2 message type (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// Header padding (`pad`, range/enum: `0..65535`).
    pub pad: Option<u16>,
    /// System status (`sysstatus`, range/enum: `0..4294967295`).
    pub sysstatus: Option<u32>,
    /// Operation status (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// DLM handler key (`key`, range/enum: `0..4294967295`).
    pub key: Option<u32>,
    /// Message sequence number (`msgnum`, range/enum: `0..4294967295`).
    pub msgnum: Option<u32>,
    /// O2DLM/cluster payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> Ocfs2Spec {
    /// Applies a single parsed `ocfs2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("pad", FieldVal::U64(v)) => {
                self.pad = Some(u16::try_from(*v).map_err(|_| "pad out of range")?);
            }
            ("sysstatus", FieldVal::U64(v)) => {
                self.sysstatus = Some(u32::try_from(*v).map_err(|_| "sysstatus out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("key", FieldVal::U64(v)) => {
                self.key = Some(u32::try_from(*v).map_err(|_| "key out of range")?);
            }
            ("msgnum", FieldVal::U64(v)) => {
                self.msgnum = Some(u32::try_from(*v).map_err(|_| "msgnum out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

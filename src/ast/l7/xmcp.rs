//! eXtensible Messaging Client Protocol (XMCP) (`xmcp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco XMCP Draft (STUN-derived, TCP 4788). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// eXtensible Messaging Client Protocol (XMCP) (`xmcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmcpSpec<'a> {
    /// XMCP message class (0=Request, 1=Indication, 2=SuccessResp, 3=ErrorResp) (`msgclass`, range/enum: `0..3`).
    pub msgclass: Option<u8>,
    /// XMCP method code (1=Register, 2=Unregister, 3=RegRefresh, 4=Publish, 5=Subscribe, 6=Withdraw, 7=Notify, 8=Keepalive) (`msgmethod`, range/enum: `0..4095`).
    pub msgmethod: Option<u16>,
    /// 96-bit transaction ID (`txid`, range/enum: `12-byte hex`).
    pub txid: Option<Vec<u8>>,
    /// XMCP header magic cookie (default 0x7f5a6842) (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// CLIENT-NAME attribute (`clientname`, range/enum: `utf8`).
    pub clientname: Option<&'a str>,
    /// CLIENT-HANDLE attribute (`clienthandle`, range/enum: `0..4294967295`).
    pub clienthandle: Option<u32>,
    /// SERVICE-IDENTITY ID (`serviceid`, range/enum: `0..65535`).
    pub serviceid: Option<u16>,
    /// SERVICE-IDENTITY version (`servicever`, range/enum: `0..65535`).
    pub servicever: Option<u16>,
    /// DOMAIN attribute (`domainname`, range/enum: `utf8`).
    pub domainname: Option<&'a str>,
    /// REALM attribute (`realm`, range/enum: `utf8`).
    pub realm: Option<&'a str>,
    /// USERNAME attribute (`username`, range/enum: `utf8`).
    pub username: Option<&'a str>,
    /// NONCE attribute (`nonce`, range/enum: `utf8`).
    pub nonce: Option<&'a str>,
    /// ERROR-CODE attribute value (`errcode`, range/enum: `0..699`).
    pub errcode: Option<u16>,
    /// ERROR-CODE reason phrase (`reason`, range/enum: `utf8`).
    pub reason: Option<&'a str>,
}

impl<'a> XmcpSpec<'a> {
    /// Applies a single parsed `xmcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgclass", FieldVal::U64(v)) => {
                self.msgclass = Some(u8::try_from(*v).map_err(|_| "msgclass out of range")?)
            }
            ("msgmethod", FieldVal::U64(v)) => {
                self.msgmethod = Some(u16::try_from(*v).map_err(|_| "msgmethod out of range")?)
            }
            ("txid", FieldVal::Bytes(v)) => self.txid = Some(v.clone()),
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("clientname", FieldVal::Str(v)) => self.clientname = Some(*v),
            ("clienthandle", FieldVal::U64(v)) => {
                self.clienthandle =
                    Some(u32::try_from(*v).map_err(|_| "clienthandle out of range")?)
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u16::try_from(*v).map_err(|_| "serviceid out of range")?)
            }
            ("servicever", FieldVal::U64(v)) => {
                self.servicever = Some(u16::try_from(*v).map_err(|_| "servicever out of range")?)
            }
            ("domainname", FieldVal::Str(v)) => self.domainname = Some(*v),
            ("realm", FieldVal::Str(v)) => self.realm = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("nonce", FieldVal::Str(v)) => self.nonce = Some(*v),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u16::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("reason", FieldVal::Str(v)) => self.reason = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

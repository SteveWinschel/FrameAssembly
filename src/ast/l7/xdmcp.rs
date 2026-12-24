//! X Display Manager Control Protocol (XDMCP) (`xdmcp`) Abstract Syntax Tree definitions.
//!
//! Standard: X Consortium XDMCP Specification v1.0 (IANA UDP 177). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X Display Manager Control Protocol (XDMCP) (`xdmcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XdmcpSpec<'a> {
    /// XDMCP version number (1) (`xdmcpver`, range/enum: `1..1`).
    pub xdmcpver: Option<u16>,
    /// Opcode (1=BroadcastQuery, 2=Query, 3=IndirectQuery, 4=ForwardQuery, 5=Willing, 6=Unwilling, 7=Request, 8=Accept, 9=Decline, 10=Manage, 11=Refuse, 12=Failed, 13=KeepAlive, 14=Alive) (`opcode`, range/enum: `1..12`).
    pub opcode: Option<u16>,
    /// Authentication name (e.g., XDM-AUTHENTICATION-1) (`authname`, range/enum: `utf8`).
    pub authname: Option<&'a str>,
    /// Authentication data bytes (`authdata`, range/enum: `bytes`).
    pub authdata: Option<Vec<u8>>,
    /// X11 display number (Request/Manage) (`displaynum`, range/enum: `0..65535`).
    pub displaynum: Option<u16>,
    /// Display hostname string (Willing/Unwilling) (`hostname`, range/enum: `utf8`).
    pub hostname: Option<&'a str>,
    /// Status/reason text (Willing/Unwilling/Decline/Failed) (`statusmsg`, range/enum: `utf8`).
    pub statusmsg: Option<&'a str>,
    /// XDMCP session ID (Accept/Manage/KeepAlive) (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Display class string (Manage) (`dispclass`, range/enum: `utf8`).
    pub dispclass: Option<&'a str>,
    /// Manufacturer display ID (`manufid`, range/enum: `utf8`).
    pub manufid: Option<&'a str>,
    /// Authorization protocol name (`mproto`, range/enum: `utf8`).
    pub mproto: Option<&'a str>,
    /// Authorization cookie/data (`mdata`, range/enum: `bytes`).
    pub mdata: Option<Vec<u8>>,
}

impl<'a> XdmcpSpec<'a> {
    /// Applies a single parsed `xdmcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("xdmcpver", FieldVal::U64(v)) => {
                self.xdmcpver = Some(u16::try_from(*v).map_err(|_| "xdmcpver out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("authname", FieldVal::Str(v)) => self.authname = Some(*v),
            ("authdata", FieldVal::Bytes(v)) => self.authdata = Some(v.clone()),
            ("displaynum", FieldVal::U64(v)) => {
                self.displaynum = Some(u16::try_from(*v).map_err(|_| "displaynum out of range")?)
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("statusmsg", FieldVal::Str(v)) => self.statusmsg = Some(*v),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("dispclass", FieldVal::Str(v)) => self.dispclass = Some(*v),
            ("manufid", FieldVal::Str(v)) => self.manufid = Some(*v),
            ("mproto", FieldVal::Str(v)) => self.mproto = Some(*v),
            ("mdata", FieldVal::Bytes(v)) => self.mdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

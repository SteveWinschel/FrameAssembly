//! IEN 116 Host Name Server (`nameserver`) Abstract Syntax Tree definitions.
//!
//! Standard: IEN 116 (<https://www.rfc-editor.org/ien/ien116.txt>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// IEN 116 Host Name Server (`nameserver`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NameserverSpec<'a> {
    /// IEN 116 op (1=NAME, 2=ADDR, 3=ERROR) (`opcode`, range/enum: `1..=3`).
    pub opcode: Option<u8>,
    /// Length of trailing data field (`bytecount`, range/enum: `0..255`).
    pub bytecount: Option<u8>,
    /// Entry prefix ('!'=name, '@'=addr, ';'=err) (`entrytype`, range/enum: `ASCII`).
    pub entrytype: Option<&'a str>,
    /// Host name token (`hostname`, range/enum: `0..250 bytes`).
    pub hostname: Option<&'a str>,
    /// Returned 4-byte IPv4 address for op=2 (`hostaddr`, range/enum: `IPv4`).
    pub hostaddr: Option<Ipv4Addr>,
}

impl<'a> NameserverSpec<'a> {
    /// Applies a single parsed `nameserver` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("bytecount", FieldVal::U64(v)) => {
                self.bytecount = Some(u8::try_from(*v).map_err(|_| "bytecount out of range")?);
            }
            ("entrytype", FieldVal::Str(v)) => self.entrytype = Some(*v),
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("hostaddr", FieldVal::Ip(IpAddr::V4(v))) => self.hostaddr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

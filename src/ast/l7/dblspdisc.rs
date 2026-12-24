//! Dropbox LAN Sync Discovery Protocol (`dblspdisc`) Abstract Syntax Tree definitions.
//!
//! Standard: Dropbox LAN Sync Discovery Protocol (UDP 17500 JSON). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Dropbox LAN Sync Discovery Protocol (`dblspdisc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DblspdiscSpec<'a> {
    /// Host identifier integer (`hostint`, range/enum: `0..18446744073709551615`).
    pub hostint: Option<u64>,
    /// Protocol version array (`version`, range/enum: `0..32B`).
    pub version: Option<&'a str>,
    /// Host display name (`displayname`, range/enum: `0..255B`).
    pub displayname: Option<&'a str>,
    /// TCP LAN sync port (`syncport`, range/enum: `1..65535`).
    pub syncport: Option<u16>,
    /// Comma-separated shared namespace IDs (`namespaces`, range/enum: `0..255B`).
    pub namespaces: Option<&'a str>,
    /// Full raw JSON beacon (`rawjson`, range/enum: `0..1400B`).
    pub rawjson: Option<&'a str>,
}

impl<'a> DblspdiscSpec<'a> {
    /// Applies a single parsed `dblspdisc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hostint", FieldVal::U64(v)) => self.hostint = Some(*v),
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("displayname", FieldVal::Str(v)) => self.displayname = Some(*v),
            ("syncport", FieldVal::U64(v)) => {
                self.syncport = Some(u16::try_from(*v).map_err(|_| "syncport out of range")?);
            }
            ("namespaces", FieldVal::Str(v)) => self.namespaces = Some(*v),
            ("rawjson", FieldVal::Str(v)) => self.rawjson = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

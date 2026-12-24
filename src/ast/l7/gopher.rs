//! Gopher (`gopher`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1436. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Gopher (`gopher`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GopherSpec<'a> {
    /// Gopher selector string sent in client request (`selector`, range/enum: `0..255 bytes`).
    pub selector: Option<&'a str>,
    /// Emit server directory menu line instead of client selector request (`directory`, range/enum: `flag`).
    pub directory: Option<bool>,
    /// Gopher directory item type byte (e.g., '0' text, '1' menu, 'i' info) (`itemtype`, range/enum: `ASCII char code (48..122)`).
    pub itemtype: Option<u8>,
    /// User-visible display name for directory menu entry (`display`, range/enum: `0..255 bytes`).
    pub display: Option<&'a str>,
    /// Target hostname column in directory menu line (`serverhost`, range/enum: `0..255 bytes`).
    pub serverhost: Option<&'a str>,
    /// Target TCP port column in directory menu line (`port`, range/enum: `1..65535`).
    pub port: Option<u16>,
    /// Optional tab-separated search query appended to selector (`search`, range/enum: `0..255 bytes`).
    pub search: Option<&'a str>,
}

impl<'a> GopherSpec<'a> {
    /// Applies a single parsed `gopher` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("selector", FieldVal::Str(v)) => self.selector = Some(*v),
            ("directory", FieldVal::Bool(v)) => self.directory = Some(*v),
            ("directory", FieldVal::Flag) => self.directory = Some(true),
            ("itemtype", FieldVal::U64(v)) => {
                self.itemtype = Some(u8::try_from(*v).map_err(|_| "itemtype out of range")?);
            }
            ("display", FieldVal::Str(v)) => self.display = Some(*v),
            ("serverhost", FieldVal::Str(v)) => self.serverhost = Some(*v),
            ("port", FieldVal::U64(v)) => {
                self.port = Some(u16::try_from(*v).map_err(|_| "port out of range")?);
            }
            ("search", FieldVal::Str(v)) => self.search = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

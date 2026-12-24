//! libp2p multistream-select 1.0 (`libp2p`) Abstract Syntax Tree definitions.
//!
//! Standard: libp2p multistream-select Spec (<https://github.com/multiformats/multistream-select>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// libp2p multistream-select 1.0 (`libp2p`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Libp2pSpec<'a> {
    /// Protocol ID path (`protoid`, range/enum: `ASCII`).
    pub protoid: Option<&'a str>,
    /// Send 'ls' listing request (`ls`, range/enum: `true|false`).
    pub ls: Option<bool>,
    /// Send 'na' unsupported response (`na`, range/enum: `true|false`).
    pub na: Option<bool>,
}

impl<'a> Libp2pSpec<'a> {
    /// Applies a single parsed `libp2p` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protoid", FieldVal::Str(v)) => self.protoid = Some(*v),
            ("ls", FieldVal::Bool(v)) => self.ls = Some(*v),
            ("ls", FieldVal::Flag) => self.ls = Some(true),
            ("na", FieldVal::Bool(v)) => self.na = Some(*v),
            ("na", FieldVal::Flag) => self.na = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

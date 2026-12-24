//! Application Configuration Access Protocol (ACAP) (`acap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2244. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Application Configuration Access Protocol (ACAP) (`acap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcapSpec<'a> {
    /// Command tag or '*' untagged (`tag`, range/enum: `ASCII`).
    pub tag: Option<&'a str>,
    /// ACAP command/response verb (`command`, range/enum: `ASCII`).
    pub command: Option<&'a str>,
    /// Send capability greeting (`capability`, range/enum: `bool`).
    pub capability: Option<bool>,
    /// Emit LOGIN command (`login`, range/enum: `bool`).
    pub login: Option<bool>,
    /// Emit LOGOUT command (`logout`, range/enum: `bool`).
    pub logout: Option<bool>,
    /// Emit NOOP command (`noop`, range/enum: `bool`).
    pub noop: Option<bool>,
    /// Emit SEARCH command (`search`, range/enum: `bool`).
    pub search: Option<bool>,
    /// Emit STORE command (`store`, range/enum: `bool`).
    pub store: Option<bool>,
    /// Dataset path (`dataset`, range/enum: `ASCII`).
    pub dataset: Option<&'a str>,
    /// Entry name (`entry`, range/enum: `ASCII`).
    pub entry: Option<&'a str>,
    /// Attribute name (`attr`, range/enum: `ASCII`).
    pub attr: Option<&'a str>,
    /// Response/parameter text (`text`, range/enum: `ASCII`).
    pub text: Option<&'a str>,
}

impl<'a> AcapSpec<'a> {
    /// Applies a single parsed `acap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tag", FieldVal::Str(v)) => self.tag = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("capability", FieldVal::Bool(v)) => self.capability = Some(*v),
            ("capability", FieldVal::Flag) => self.capability = Some(true),
            ("login", FieldVal::Bool(v)) => self.login = Some(*v),
            ("login", FieldVal::Flag) => self.login = Some(true),
            ("logout", FieldVal::Bool(v)) => self.logout = Some(*v),
            ("logout", FieldVal::Flag) => self.logout = Some(true),
            ("noop", FieldVal::Bool(v)) => self.noop = Some(*v),
            ("noop", FieldVal::Flag) => self.noop = Some(true),
            ("search", FieldVal::Bool(v)) => self.search = Some(*v),
            ("search", FieldVal::Flag) => self.search = Some(true),
            ("store", FieldVal::Bool(v)) => self.store = Some(*v),
            ("store", FieldVal::Flag) => self.store = Some(true),
            ("dataset", FieldVal::Str(v)) => self.dataset = Some(*v),
            ("entry", FieldVal::Str(v)) => self.entry = Some(*v),
            ("attr", FieldVal::Str(v)) => self.attr = Some(*v),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

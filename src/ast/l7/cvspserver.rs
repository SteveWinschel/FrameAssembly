//! CVS Password Server Protocol (cvspserver) (`cvspserver`) Abstract Syntax Tree definitions.
//!
//! Standard: CVS Client/Server Protocol Spec (TCP 2401). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// CVS Password Server Protocol (cvspserver) (`cvspserver`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CvspserverSpec<'a> {
    /// CVS pserver request/response line (`command`, range/enum: `ASCII`).
    pub command: Option<&'a str>,
    /// Shorthand for BEGIN AUTH REQUEST (`auth`, range/enum: `bool`).
    pub auth: Option<bool>,
    /// Shorthand for BEGIN VERIFICATION REQUEST (`verify`, range/enum: `bool`).
    pub verify: Option<bool>,
    /// Repository Root path (`root`, range/enum: `ASCII`).
    pub root: Option<&'a str>,
    /// Auth username (`username`, range/enum: `ASCII`).
    pub username: Option<&'a str>,
    /// Trivially scrambled pserver password (`password`, range/enum: `ASCII`).
    pub password: Option<&'a str>,
    /// Valid-responses line (`validresp`, range/enum: `ASCII`).
    pub validresp: Option<&'a str>,
    /// Directory command path (`directory`, range/enum: `ASCII`).
    pub directory: Option<&'a str>,
    /// Entry line (`entry`, range/enum: `ASCII`).
    pub entry: Option<&'a str>,
    /// Argument line (`argument`, range/enum: `ASCII`).
    pub argument: Option<&'a str>,
}

impl<'a> CvspserverSpec<'a> {
    /// Applies a single parsed `cvspserver` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("auth", FieldVal::Bool(v)) => self.auth = Some(*v),
            ("auth", FieldVal::Flag) => self.auth = Some(true),
            ("verify", FieldVal::Bool(v)) => self.verify = Some(*v),
            ("verify", FieldVal::Flag) => self.verify = Some(true),
            ("root", FieldVal::Str(v)) => self.root = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("validresp", FieldVal::Str(v)) => self.validresp = Some(*v),
            ("directory", FieldVal::Str(v)) => self.directory = Some(*v),
            ("entry", FieldVal::Str(v)) => self.entry = Some(*v),
            ("argument", FieldVal::Str(v)) => self.argument = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

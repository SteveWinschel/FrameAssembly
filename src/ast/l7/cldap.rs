//! Connectionless LDAP (CLDAP) (`cldap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1798 / RFC 3893 / MS-ADTS 6.3.3. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Connectionless LDAP (CLDAP) (`cldap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CldapSpec<'a> {
    /// LDAP Message ID (`msgid`, range/enum: `0..2147483647`).
    pub msgid: Option<u32>,
    /// Emit SearchRequest (0x63) (`searchreq`, range/enum: `bool`).
    pub searchreq: Option<bool>,
    /// Emit SearchResultEntry (0x64) (`searchres`, range/enum: `bool`).
    pub searchres: Option<bool>,
    /// Emit SearchResultDone (0x65) (`searchdone`, range/enum: `bool`).
    pub searchdone: Option<bool>,
    /// Base DN string (`basedn`, range/enum: `UTF-8`).
    pub basedn: Option<&'a str>,
    /// Scope (0=baseObject, 1=singleLevel, 2=wholeSubtree) (`scope`, range/enum: `0..2`).
    pub scope: Option<u8>,
    /// DerefAliases (`deref`, range/enum: `0..3`).
    pub deref: Option<u8>,
    /// Size limit (`sizelimit`, range/enum: `0..2147483647`).
    pub sizelimit: Option<u32>,
    /// Time limit (`timelimit`, range/enum: `0..2147483647`).
    pub timelimit: Option<u32>,
    /// TypesOnly flag (`typesonly`, range/enum: `bool`).
    pub typesonly: Option<bool>,
    /// Presence filter attribute (`filter`, range/enum: `UTF-8`).
    pub filter: Option<&'a str>,
    /// Result code for SearchResultDone (`resultcode`, range/enum: `0..127`).
    pub resultcode: Option<u8>,
}

impl<'a> CldapSpec<'a> {
    /// Applies a single parsed `cldap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("searchreq", FieldVal::Bool(v)) => self.searchreq = Some(*v),
            ("searchreq", FieldVal::Flag) => self.searchreq = Some(true),
            ("searchres", FieldVal::Bool(v)) => self.searchres = Some(*v),
            ("searchres", FieldVal::Flag) => self.searchres = Some(true),
            ("searchdone", FieldVal::Bool(v)) => self.searchdone = Some(*v),
            ("searchdone", FieldVal::Flag) => self.searchdone = Some(true),
            ("basedn", FieldVal::Str(v)) => self.basedn = Some(*v),
            ("scope", FieldVal::U64(v)) => {
                self.scope = Some(u8::try_from(*v).map_err(|_| "scope out of range")?)
            }
            ("deref", FieldVal::U64(v)) => {
                self.deref = Some(u8::try_from(*v).map_err(|_| "deref out of range")?)
            }
            ("sizelimit", FieldVal::U64(v)) => {
                self.sizelimit = Some(u32::try_from(*v).map_err(|_| "sizelimit out of range")?)
            }
            ("timelimit", FieldVal::U64(v)) => {
                self.timelimit = Some(u32::try_from(*v).map_err(|_| "timelimit out of range")?)
            }
            ("typesonly", FieldVal::Bool(v)) => self.typesonly = Some(*v),
            ("typesonly", FieldVal::Flag) => self.typesonly = Some(true),
            ("filter", FieldVal::Str(v)) => self.filter = Some(*v),
            ("resultcode", FieldVal::U64(v)) => {
                self.resultcode = Some(u8::try_from(*v).map_err(|_| "resultcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Network News Transfer Protocol (NNTP) (`nntp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3977 / RFC 4643 (IANA TCP 119). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Network News Transfer Protocol (NNTP) (`nntp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NntpSpec<'a> {
    /// RFC 3977 / 4643 NNTP command verb (`cmd`, range/enum: `capabilities|mode|group|listgroup|next|last|article|head|body|stat|post|ihave|list|newgroups|newnews|authinfo|help|date|over|hdr|quit`).
    pub cmd: Option<&'a str>,
    /// Newsgroup name (GROUP/LISTGROUP/NEWNEWS) (`newsgroup`, range/enum: `utf8`).
    pub newsgroup: Option<&'a str>,
    /// Article number or &lt;message-id&gt; (`articleid`, range/enum: `utf8`).
    pub articleid: Option<&'a str>,
    /// LIST subcommand keyword (`listkw`, range/enum: `ACTIVE|NEWSGROUPS|OVERVIEW.FMT|HEADERS`).
    pub listkw: Option<&'a str>,
    /// AUTHINFO USER value (`authuser`, range/enum: `utf8`).
    pub authuser: Option<&'a str>,
    /// AUTHINFO PASS value (`authpass`, range/enum: `utf8`).
    pub authpass: Option<&'a str>,
    /// Article range for OVER/HDR/LISTGROUP (`range`, range/enum: `utf8`).
    pub range: Option<&'a str>,
    /// Header field name for HDR command (`headername`, range/enum: `utf8`).
    pub headername: Option<&'a str>,
    /// If nonzero, emit NNTP server response line (`statuscode`, range/enum: `0|100..599`).
    pub statuscode: Option<u16>,
    /// Server response status message text (`statustext`, range/enum: `utf8`).
    pub statustext: Option<&'a str>,
    /// Shortcut for 200 posting allowed greeting (`posting`, range/enum: `bool`).
    pub posting: bool,
    /// Optional multi-line body terminated by \r\n.\r\n (`multiline`, range/enum: `utf8`).
    pub multiline: Option<&'a str>,
}

impl<'a> NntpSpec<'a> {
    /// Applies a single parsed `nntp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("newsgroup", FieldVal::Str(v)) => self.newsgroup = Some(*v),
            ("articleid", FieldVal::Str(v)) => self.articleid = Some(*v),
            ("listkw", FieldVal::Str(v)) => self.listkw = Some(*v),
            ("authuser", FieldVal::Str(v)) => self.authuser = Some(*v),
            ("authpass", FieldVal::Str(v)) => self.authpass = Some(*v),
            ("range", FieldVal::Str(v)) => self.range = Some(*v),
            ("headername", FieldVal::Str(v)) => self.headername = Some(*v),
            ("statuscode", FieldVal::U64(v)) => {
                self.statuscode = Some(u16::try_from(*v).map_err(|_| "statuscode out of range")?)
            }
            ("statustext", FieldVal::Str(v)) => self.statustext = Some(*v),
            ("posting", FieldVal::Flag) => self.posting = true,
            ("multiline", FieldVal::Str(v)) => self.multiline = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

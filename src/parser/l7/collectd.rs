//! collectd Binary Network Protocol (`collectd`, UDP port `25826`) Layer 7 field parser.
//!
//! Implements the `winnow` parser combinator for collectd binary network monitoring (`collectd`)
//! packets over UDP port `25826` in FrameAssembly `.frasm` specifications. Parses the `collectd`
//! protocol keyword alongside `hostname` (strictly using `Token::Kw("hostname")`), `plugin`, `type`,
//! `gauge`, `counter`, `value`, and `interval` telemetry modifiers.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u64, tag};

/// Parses a `collectd` protocol declaration or binary TLV metric modifier.
pub(crate) fn parse_collectd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("collectd"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Collectd, (s.start, s.len()))),
        (tag(Token::Kw("hostname")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("COLLECTD_HOSTNAME", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("plugin")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("COLLECTD_PLUGIN", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("type")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("COLLECTD_TYPE", v, (s.start, s.end - s.start))
        }),
        tag(Token::Kw("gauge")).map(|(_, s)| {
            ParsedField::L7StringField("COLLECTD_VALKIND", "gauge", (s.start, s.len()))
        }),
        tag(Token::Kw("counter")).map(|(_, s)| {
            ParsedField::L7StringField("COLLECTD_VALKIND", "counter", (s.start, s.len()))
        }),
        (tag(Token::Kw("value")), cut_err(parse_any_str)).map(|((_, s), v)| {
            ParsedField::L7StringField("COLLECTD_VALUE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("interval")), cut_err(parse_u64)).map(|((_, s), v)| {
            ParsedField::L7U64Field("COLLECTD_INTERVAL", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

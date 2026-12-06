//! Cisco UniDirectional Link Detection (UDLD, RFC 5171) Layer 2 field parser.
//!
//! Implements the `winnow` parser combinator for RFC 5171 Cisco UniDirectional Link Detection
//! (`udld`) Layer 2 control packets in FrameAssembly `.frasm` specifications. Recognizes the
//! `udld` protocol keyword, opcode shorthands (`probe`, `echo`, `flush`), and identity TLV
//! modifiers (`deviceid`, `portid`) carried inside IEEE 802.3 LLC/SNAP (`00:00:0C:0x0111`)
//! Ethernet frames.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::Protocol;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_str_val, tag};

/// Parses a UDLD (`udld`) protocol declaration or TLV modifier.
pub(crate) fn parse_udld_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Udld).map(|(_, s)| ParsedField::Protocol(Protocol::Udld, (s.start, s.len()))),
        tag(Token::Probe)
            .map(|(_, s)| ParsedField::L7StringField("UDLD_OPCODE", "probe", (s.start, s.len()))),
        tag(Token::Echo)
            .map(|(_, s)| ParsedField::L7StringField("UDLD_OPCODE", "echo", (s.start, s.len()))),
        tag(Token::Flush)
            .map(|(_, s)| ParsedField::L7StringField("UDLD_OPCODE", "flush", (s.start, s.len()))),
        (tag(Token::DeviceId), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("UDLD_DEVICEID", v, (s.start, s.end - s.start))
        }),
        (tag(Token::PortId), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("UDLD_PORTID", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

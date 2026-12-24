//! Modbus TCP Layer 7 industrial automation and SCADA register field parser.
//!
//! This module implements the `winnow` parser combinator for `modbus` Application Protocol (`MBAP`)
//! frames over TCP port 502 in FrameAssembly `.frasm` specifications. It recognizes the `modbus`
//! protocol keyword, MBAP transaction IDs (`txid`), protocol IDs (`protoid`), slave unit IDs
//! (`unitid`), explicit `func` names, shorthand function keywords (`readcoils`,
//! `readdiscreteinputs`, `readholdingregisters`, `readinputregisters`, `writesinglecoil`,
//! `writesingleregister`, `writemultipleregisters`), starting addresses (`addr`), register
//! counts (`count`), register values (`value`), exception codes (`errcode`), and `isresponse` flags.

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_u32, tag};

/// Parses a Modbus protocol declaration or register field.
pub(crate) fn parse_modbus_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Kw("modbus"))
                .map(|(_, s)| ParsedField::Protocol(Protocol::Modbus, (s.start, s.len()))),
            tag(Token::Kw("readcoils"))
                .map(|(_, s)| ParsedField::L7StringField("FUNC", "READ_COILS", (s.start, s.len()))),
            tag(Token::Kw("readdiscreteinputs")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "READ_DISCRETE_INPUTS", (s.start, s.len()))
            }),
            tag(Token::Kw("readholdingregisters")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "READ_HOLDING_REGISTERS", (s.start, s.len()))
            }),
            tag(Token::Kw("readinputregisters")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "READ_INPUT_REGISTERS", (s.start, s.len()))
            }),
            tag(Token::Kw("writesinglecoil")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "WRITE_SINGLE_COIL", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::Kw("writesingleregister")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "WRITE_SINGLE_REGISTER", (s.start, s.len()))
            }),
            tag(Token::Kw("writemultipleregisters")).map(|(_, s)| {
                ParsedField::L7StringField("FUNC", "WRITE_MULTIPLE_REGISTERS", (s.start, s.len()))
            }),
            (tag(Token::Kw("txid")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("TXID", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("protoid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("PROTO_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("unitid")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("UNITID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Kw("func")), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("FUNC", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::Kw("addr")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("ADDR", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("count")), cut_err(parse_u32))
                .map(|((_, s), v)| ParsedField::L7U32Field("COUNT", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("value")), parse_u32)
                .map(|((_, s), v)| ParsedField::L7U32Field("VALUE", v, (s.start, s.end - s.start))),
            (tag(Token::Kw("errcode")), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("MODBUS_EXC", v, (s.start, s.end - s.start))
            }),
            tag(Token::Kw("isresponse"))
                .map(|(_, s)| ParsedField::L7Flag("IS_RESPONSE", (s.start, s.len()))),
        )),
    ))
    .parse_next(input)
}

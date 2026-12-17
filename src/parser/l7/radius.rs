//! Remote Authentication Dial-In User Service (RADIUS) Layer 7 field parser.
//!
//! This module implements the `winnow` parser combinator for RFC 2865, RFC 2866, and RFC 5176
//! `radius` authentication, accounting, Disconnect, and Change-of-Authorization packets in
//! FrameAssembly `.frasm` specifications. It recognizes the `radius` protocol keyword, packet
//! code shorthands (`accessrequest`, `accessaccept`, `accessreject`, `accesschallenge`,
//! `accountingrequest`, `accountingresponse`, `disconnectrequest`, `disconnectack`,
//! `disconnectnak`, `coarequest`, `coaack`, `coanak`), explicit `code` strings, packet
//! identifiers (`id`), usernames (`user`), NAS IP addresses (`nasip`), service types
//! (`servicetype`), framed client IP addresses (`framedip`), station identifiers (`callingid`,
//! `calledid`), and NAS identifiers (`hostname`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{
    ParsedField, Stream, parse_any_str, parse_ip, parse_str_val, parse_u16, parse_u32, tag,
};

/// Parses a RADIUS protocol declaration or AAA attribute field.
pub(crate) fn parse_radius_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            tag(Token::Radius)
                .map(|(_, s)| ParsedField::Protocol(Protocol::Radius, (s.start, s.len()))),
            tag(Token::AccessRequest).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCESS_REQUEST", (s.start, s.len()))
            }),
            tag(Token::AccessAccept).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCESS_ACCEPT", (s.start, s.len()))
            }),
            tag(Token::AccessReject).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCESS_REJECT", (s.start, s.len()))
            }),
            tag(Token::AccessChallenge).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCESS_CHALLENGE", (s.start, s.len()))
            }),
            tag(Token::AccountingRequest).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCOUNTING_REQUEST", (s.start, s.len()))
            }),
            tag(Token::AccountingResponse).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "ACCOUNTING_RESPONSE", (s.start, s.len()))
            }),
        )),
        alt((
            tag(Token::DisconnectRequest).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "DISCONNECT_REQUEST", (s.start, s.len()))
            }),
            tag(Token::DisconnectAck).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "DISCONNECT_ACK", (s.start, s.len()))
            }),
            tag(Token::DisconnectNak).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "DISCONNECT_NAK", (s.start, s.len()))
            }),
            tag(Token::CoaRequest).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "COA_REQUEST", (s.start, s.len()))
            }),
            tag(Token::CoaAck).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "COA_ACK", (s.start, s.len()))
            }),
            tag(Token::CoaNak).map(|(_, s)| {
                ParsedField::L7StringField("CODE", "COA_NAK", (s.start, s.len()))
            }),
        )),
        alt((
            (tag(Token::Code), parse_str_val)
                .map(|((_, s), v)| ParsedField::L7StringField("CODE", v, (s.start, s.end - s.start))),
            (tag(Token::Id), parse_u16)
                .map(|((_, s), v)| ParsedField::IcmpId(v, (s.start, s.end - s.start))),
            (tag(Token::User), parse_str_val)
                .map(|((_, s), v)| ParsedField::User(v, (s.start, s.end - s.start))),
            (tag(Token::NasIp), cut_err(parse_ip))
                .map(|((_, s), v)| ParsedField::L7IpField("NAS_IP", v, (s.start, s.end - s.start))),
            (tag(Token::ServiceType), cut_err(parse_u32)).map(|((_, s), v)| {
                ParsedField::L7U32Field("SERVICE_TYPE", v, (s.start, s.end - s.start))
            }),
            (tag(Token::FramedIp), cut_err(parse_ip)).map(|((_, s), v)| {
                ParsedField::L7IpField("FRAMED_IP", v, (s.start, s.end - s.start))
            }),
        )),
        alt((
            (tag(Token::CallingId), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("RADIUS_CALLING_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::CalledId), parse_any_str).map(|((_, s), v)| {
                ParsedField::L7StringField("RADIUS_CALLED_ID", v, (s.start, s.end - s.start))
            }),
            (tag(Token::Hostname), cut_err(parse_any_str)).map(|((_, s), v)| {
                ParsedField::L7StringField("HOSTNAME", v, (s.start, s.end - s.start))
            }),
        )),
    ))
    .parse_next(input)
}

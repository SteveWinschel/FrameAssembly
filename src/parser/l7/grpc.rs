//! gRPC Remote Procedure Call (gRPC over HTTP/2) Layer 7 protocol field parser.
//!
//! This module implements the `winnow` parser combinator for `grpc` length-prefixed Protobuf calls
//! and HTTP/2 header/trailer frames in FrameAssembly `.frasm` specifications. It recognizes the
//! `grpc` protocol keyword, fully qualified service names (`service`), RPC method names
//! (`method`), and gRPC trailer status codes (`grpcstatus`).

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;
use crate::parser::{ParsedField, Stream, parse_any_str, parse_str_val, parse_u32, tag};

/// Parses a gRPC protocol declaration or RPC call field.
pub(crate) fn parse_grpc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        tag(Token::Kw("grpc"))
            .map(|(_, s)| ParsedField::Protocol(Protocol::Grpc, (s.start, s.len()))),
        (tag(Token::Kw("service")), cut_err(parse_str_val)).map(|((_, s), v)| {
            ParsedField::L7StringField("SERVICE", v, (s.start, s.end - s.start))
        }),
        (tag(Token::Kw("method")), cut_err(parse_any_str))
            .map(|((_, s), v)| ParsedField::L7StringField("METHOD", v, (s.start, s.end - s.start))),
        (tag(Token::Kw("grpcstatus")), cut_err(parse_u32)).map(|((_, s), v)| {
            ParsedField::L7U32Field("GRPC_STATUS", v, (s.start, s.end - s.start))
        }),
    ))
    .parse_next(input)
}

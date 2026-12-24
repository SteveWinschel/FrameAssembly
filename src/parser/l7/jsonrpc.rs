//! JSON-RPC 2.0 over HTTP (`jsonrpc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jsonrpc` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jsonrpc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rpcver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rpcid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `jsonrpc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jsonrpc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jsonrpc, "jsonrpc", FIELDS, input)
}

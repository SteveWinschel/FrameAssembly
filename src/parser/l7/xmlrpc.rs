//! XML-RPC over HTTP (`xmlrpc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xmlrpc` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xmlrpc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rpcname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "isresp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "faultcode",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `xmlrpc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xmlrpc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xmlrpc, "xmlrpc", FIELDS, input)
}

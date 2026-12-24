//! H.248 / MEGACO Binary BER Encoding (`h248`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `h248` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `h248`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "midip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "midport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ctxid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "txreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "txreply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "txpending",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "txack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "errtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "termid",
        kind: FieldKind::Str,
    },
];

/// Parses a `h248` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_h248_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::H248, "h248", FIELDS, input)
}

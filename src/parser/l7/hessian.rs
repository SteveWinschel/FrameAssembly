//! Hessian 2.0 Binary RPC (`hessian`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hessian` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hessian`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hmajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hminor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "op",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "argcount",
        kind: FieldKind::U8,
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
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `hessian` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hessian_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hessian, "hessian", FIELDS, input)
}

//! Apache Etch Binary RPC Protocol (`etch`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `etch` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `etch`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "signature",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msglength",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "typecode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `etch` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_etch_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Etch, "etch", FIELDS, input)
}

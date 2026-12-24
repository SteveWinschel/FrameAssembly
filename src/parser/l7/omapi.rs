//! ISC OMAPI (Object Management API) (`omapi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `omapi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `omapi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "authid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "authlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "handle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "objname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `omapi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_omapi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Omapi, "omapi", FIELDS, input)
}

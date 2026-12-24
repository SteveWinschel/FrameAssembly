//! SAP Network Interface (SAP NI) (`sapni`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sapni` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sapni`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nulterm",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "niversion",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "routever",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "entries",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "talkmode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "restnodes",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "routeoffset",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::I32,
    },
];

/// Parses a `sapni` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sapni_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sapni, "sapni", FIELDS, input)
}

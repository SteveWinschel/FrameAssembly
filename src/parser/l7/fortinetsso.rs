//! Fortinet Single Sign-On (FSSO) (`fortinetsso`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fortinetsso` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fortinetsso`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "payloadlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "userstr",
        kind: FieldKind::Str,
    },
];

/// Parses a `fortinetsso` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fortinetsso_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fortinetsso, "fortinetsso", FIELDS, input)
}

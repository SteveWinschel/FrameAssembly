//! Android Debug Bridge Client-Server (`adbcs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `adbcs` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `adbcs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hexlen",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "failreason",
        kind: FieldKind::Str,
    },
];

/// Parses a `adbcs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_adbcs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Adbcs, "adbcs", FIELDS, input)
}

//! RFC 9298 / RFC 9484 / RFC 9297 MASQUE CONNECT-UDP/IP proxy encapsulation (`masque`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `masque` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `masque`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "target",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targetport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contextid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "capsule",
        kind: FieldKind::U8,
    },
];

/// Parses a `masque` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_masque_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Masque, "masque", FIELDS, input)
}

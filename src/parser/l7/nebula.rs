//! Slack Nebula Overlay Protocol (`nebula`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nebula` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nebula`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nebver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "remoteidx",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgcounter",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nebula` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nebula_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nebula, "nebula", FIELDS, input)
}

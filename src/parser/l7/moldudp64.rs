//! Nasdaq MoldUDP64 (`moldudp64`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `moldudp64` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `moldudp64`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "session",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `moldudp64` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_moldudp64_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Moldudp64, "moldudp64", FIELDS, input)
}

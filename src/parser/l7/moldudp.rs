//! Nasdaq MoldUDP (`moldudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `moldudp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `moldudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "session",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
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

/// Parses a `moldudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_moldudp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Moldudp, "moldudp", FIELDS, input)
}

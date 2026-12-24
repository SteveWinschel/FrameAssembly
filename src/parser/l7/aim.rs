//! AOL Instant Messenger (OSCAR/FLAP) (`aim`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `aim` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `aim`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmdstart",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `aim` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_aim_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Aim, "aim", FIELDS, input)
}

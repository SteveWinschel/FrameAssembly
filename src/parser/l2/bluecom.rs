//! Bachmann bluecom Real-Time Ethernet (`bluecom`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bluecom` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bluecom`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "format",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blocknb",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "segcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "auth",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sourceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "destid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bluecom` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bluecom_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bluecom, "bluecom", FIELDS, input)
}

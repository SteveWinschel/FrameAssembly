//! SPICE Remote Desktop Protocol (`spice`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `spice` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `spice`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "connid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "channeltype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `spice` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_spice_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Spice, "spice", FIELDS, input)
}

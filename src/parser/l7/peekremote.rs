//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `peekremote` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `peekremote`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "signaldbm",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "noisedbm",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "packetlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "slicelen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `peekremote` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_peekremote_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Peekremote, "peekremote", FIELDS, input)
}

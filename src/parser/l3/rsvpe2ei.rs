//! RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rsvpe2ei` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rsvpe2ei`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sendttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
];

/// Parses a `rsvpe2ei` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rsvpe2ei_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rsvpe2ei, "rsvpe2ei", FIELDS, input)
}

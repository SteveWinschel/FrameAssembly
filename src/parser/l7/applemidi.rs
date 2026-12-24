//! Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `applemidi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `applemidi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ssrc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "name",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ts1",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "ts2",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "ts3",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "rseqno",
        kind: FieldKind::U32,
    },
];

/// Parses a `applemidi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_applemidi_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Applemidi, "applemidi", FIELDS, input)
}

//! VB-Audio VBAN Audio-over-IP (`vban`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vban` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vban`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srindex",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nbsamples",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nbchannels",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datafmt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "codec",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "framecounter",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "audiodata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vban` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vban_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vban, "vban", FIELDS, input)
}

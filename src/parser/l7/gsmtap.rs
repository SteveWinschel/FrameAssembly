//! GSM Radiotap UDP Encapsulation (`gsmtap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gsmtap` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gsmtap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "taptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timeslot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "arfcn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "uplink",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "signaldbm",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "snr",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "framenum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "antenna",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subslot",
        kind: FieldKind::U8,
    },
];

/// Parses a `gsmtap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gsmtap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gsmtap, "gsmtap", FIELDS, input)
}

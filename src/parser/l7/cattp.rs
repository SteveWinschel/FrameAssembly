//! ETSI Card Application Toolkit Transport (`cattp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cattp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cattp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "csport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cdport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ackno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "winsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cattp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cattp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cattp, "cattp", FIELDS, input)
}

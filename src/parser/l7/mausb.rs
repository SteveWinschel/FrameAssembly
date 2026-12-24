//! Media Agnostic USB (MA-USB) (`mausb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mausb` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mausb`.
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
        name: "devhandle",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ephandle",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "devaddr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ssid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "token",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U8,
    },
];

/// Parses a `mausb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mausb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mausb, "mausb", FIELDS, input)
}

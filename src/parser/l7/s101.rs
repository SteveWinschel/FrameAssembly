//! S101 (Ember+ Broadcast Control Framing) (`s101`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `s101` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `s101`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "slot",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dtd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appminor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appmajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "glow",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "badcrc",
        kind: FieldKind::Bool,
    },
];

/// Parses a `s101` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_s101_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::S101, "s101", FIELDS, input)
}

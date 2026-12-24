//! Foundry / Brocade Discovery Protocol (FDP) (`fdp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fdp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fdp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "portid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "capability",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "software",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "platform",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
];

/// Parses a `fdp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fdp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fdp, "fdp", FIELDS, input)
}

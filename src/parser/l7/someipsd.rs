//! AUTOSAR SOME/IP Service Discovery (`0xFFFF8100`, UDP 30490) (`someipsd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `someipsd` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `someipsd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "entrytype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "instanceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ttl",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "endpointip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "endpointport",
        kind: FieldKind::U16,
    },
];

/// Parses a `someipsd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_someipsd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Someipsd, "someipsd", FIELDS, input)
}

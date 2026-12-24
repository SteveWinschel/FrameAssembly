//! GE Fanuc Ethernet Global Data (`egd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `egd` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `egd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "requestid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "producerid",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "exchangeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nsec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "configsig",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `egd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_egd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Egd, "egd", FIELDS, input)
}

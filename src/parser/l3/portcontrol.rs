//! Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `portcontrol` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `portcontrol`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "announce",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "map",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "peer",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "resultcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "intport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "extport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "extip",
        kind: FieldKind::Ip,
    },
];

/// Parses a `portcontrol` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_portcontrol_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Portcontrol, "portcontrol", FIELDS, input)
}

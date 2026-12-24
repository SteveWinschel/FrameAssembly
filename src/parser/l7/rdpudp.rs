//! UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rdpudp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rdpudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "snsourceack",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "uflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "receivewin",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sninitial",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mtu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "downstreammtu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fec",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "synlossy",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cookiehash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rdpudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rdpudp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rdpudp, "rdpudp", FIELDS, input)
}

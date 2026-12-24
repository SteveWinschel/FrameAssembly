//! IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ecp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ecp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "op",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "req",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "vdp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "schan",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `ecp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ecp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ecp, "ecp", FIELDS, input)
}

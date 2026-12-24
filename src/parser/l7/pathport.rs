//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pathport` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pathport`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "prot",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "resv",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pdu",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "len",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pathport` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pathport_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pathport, "pathport", FIELDS, input)
}

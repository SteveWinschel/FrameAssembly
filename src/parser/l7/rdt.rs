//! Real Data Transport (RDT) (`rdt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rdt` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rdt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "lengthincl",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "needreliable",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "isreliable",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "rdtseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "backtoback",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "slowdata",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "asmrule",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rdt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rdt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rdt, "rdt", FIELDS, input)
}

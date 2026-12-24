//! Ethernet over EtherCAT (EoE) (`eoe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `eoe` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `eoe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "adp",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ado",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mbprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mbcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eoetype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eoeport",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fragno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frameno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wkc",
        kind: FieldKind::U16,
    },
];

/// Parses a `eoe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_eoe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Eoe, "eoe", FIELDS, input)
}

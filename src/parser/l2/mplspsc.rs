//! MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplspsc` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplspsc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "req",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rev",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "fpath",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dpath",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `mplspsc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplspsc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplspsc, "mplspsc", FIELDS, input)
}

//! MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplsmac` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplsmac`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "totaltlvlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "mwflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvseq",
        kind: FieldKind::U32,
    },
];

/// Parses a `mplsmac` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplsmac_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplsmac, "mplsmac", FIELDS, input)
}

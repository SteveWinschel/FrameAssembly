//! MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplstplock` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplstplock`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "refreshtimer",
        kind: FieldKind::U16,
    },
];

/// Parses a `mplstplock` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplstplock_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplstplock, "mplstplock", FIELDS, input)
}

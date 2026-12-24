//! MPLS ITU-T Y.1711 OAM (`mplsy1711`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplsy1711` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplsy1711`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "func",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ttsitype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "defect",
        kind: FieldKind::U16,
    },
];

/// Parses a `mplsy1711` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplsy1711_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplsy1711, "mplsy1711", FIELDS, input)
}

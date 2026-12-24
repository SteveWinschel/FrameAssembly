//! MPLS-TP Fault Management (RFC 6427 FM) (`mplstpfm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplstpfm` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplstpfm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fmflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "refreshtimer",
        kind: FieldKind::U8,
    },
];

/// Parses a `mplstpfm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplstpfm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplstpfm, "mplstpfm", FIELDS, input)
}

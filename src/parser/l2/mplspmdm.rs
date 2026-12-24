//! MPLS Delay Measurement (RFC 6374 DM) (`mplspmdm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplspmdm` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplspmdm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pmflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ctrlcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "qtf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rptf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
];

/// Parses a `mplspmdm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplspmdm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplspmdm, "mplspmdm", FIELDS, input)
}

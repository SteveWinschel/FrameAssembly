//! MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) (`mplspmilmdm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplspmilmdm` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplspmilmdm`.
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

/// Parses a `mplspmilmdm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplspmilmdm_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplspmilmdm, "mplspmilmdm", FIELDS, input)
}

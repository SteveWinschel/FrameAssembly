//! MPLS Inferred Loss Measurement (RFC 6374 ILM) (`mplspmilm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mplspmilm` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mplspmilm`.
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
        name: "dflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "otf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "counter1",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "counter2",
        kind: FieldKind::U64,
    },
];

/// Parses a `mplspmilm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mplspmilm_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mplspmilm, "mplspmilm", FIELDS, input)
}

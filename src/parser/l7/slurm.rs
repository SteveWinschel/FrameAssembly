//! Slurm Workload Manager RPC Header (`slurm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `slurm` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `slurm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `slurm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_slurm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Slurm, "slurm", FIELDS, input)
}

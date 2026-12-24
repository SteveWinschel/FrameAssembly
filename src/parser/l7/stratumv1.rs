//! Stratum v1 Mining JSON-RPC (`stratumv1`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `stratumv1` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `stratumv1`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rpcid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "worker",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jobid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "useragent",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "params",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "result",
        kind: FieldKind::Str,
    },
];

/// Parses a `stratumv1` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_stratumv1_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Stratumv1, "stratumv1", FIELDS, input)
}

//! Network Data Management Protocol (NDMP) (`ndmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ndmp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ndmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ndmpver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "message",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ndmpseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "replyseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "error",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "textreason",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ndmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ndmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ndmp, "ndmp", FIELDS, input)
}

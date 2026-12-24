//! Microsoft Media Server Protocol (MMS) (`msmms`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msmms` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msmms`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rep",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "signature",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "protoid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "blocks",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmddir",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "prefix",
        kind: FieldKind::U32,
    },
];

/// Parses a `msmms` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msmms_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msmms, "msmms", FIELDS, input)
}

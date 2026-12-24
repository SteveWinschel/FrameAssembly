//! Financial Information eXchange (FIX) (`fix`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fix` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fix`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "beginstring",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgseqnum",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sendercomp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "targetcomp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sendingtime",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "encryptmethod",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "heartbeat",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "symbol",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "side",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "orderqty",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "price",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clordid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "badfixcsum",
        kind: FieldKind::Bool,
    },
];

/// Parses a `fix` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fix_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fix, "fix", FIELDS, input)
}

//! Message Session Relay Protocol (`msrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msrp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "send",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "report",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "auth",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "topath",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "frompath",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contenttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "contflag",
        kind: FieldKind::Str,
    },
];

/// Parses a `msrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msrp, "msrp", FIELDS, input)
}

//! Certificate Management Protocol (PKIX-CMP) (`cmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cmp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tcpmsgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pvno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "bodytype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "senderdn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recipientdn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sendernonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "recipnonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "freetext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pkistatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pollref",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pkider",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cmp, "cmp", FIELDS, input)
}

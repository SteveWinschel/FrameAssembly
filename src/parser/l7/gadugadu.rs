//! Gadu-Gadu IM Protocol (`gadugadu`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gadugadu` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gadugadu`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "uin",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hashtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "loginhash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "clientstatus",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientproto",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "localip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "localport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtext",
        kind: FieldKind::Str,
    },
];

/// Parses a `gadugadu` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gadugadu_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gadugadu, "gadugadu", FIELDS, input)
}

//! LISP Reliable Transport (TCP) (`lisptcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lisptcp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lisptcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "iid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "eidafi",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "eidprefixlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rloc",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xtrid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "siteid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lisptcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lisptcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lisptcp, "lisptcp", FIELDS, input)
}

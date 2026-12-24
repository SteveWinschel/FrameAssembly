//! TeamSpeak 2 Voice Protocol (`ts2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ts2` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ts2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pktclass",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "privkey",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pubkey",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pktcnt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "codec",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nickname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "loginname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ts2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ts2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ts2, "ts2", FIELDS, input)
}

//! Osmocom ip.access A-bis Multiplex (`gsmipa`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gsmipa` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gsmipa`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ping",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pong",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "idget",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "idresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "idack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rsl",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "oml",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "osmoext",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sccp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ccmtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "extproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "unitname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serialnum",
        kind: FieldKind::Str,
    },
];

/// Parses a `gsmipa` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gsmipa_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gsmipa, "gsmipa", FIELDS, input)
}

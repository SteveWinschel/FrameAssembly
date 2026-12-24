//! Dropbox LAN Sync Protocol (`dblsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dblsp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dblsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reclen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "handshake",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "appdata",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "alert",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ccs",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dblsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dblsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dblsp, "dblsp", FIELDS, input)
}

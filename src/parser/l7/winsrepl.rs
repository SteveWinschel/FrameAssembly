//! WINS Replication Protocol (`winsrepl`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `winsrepl` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `winsrepl`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "wrsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "wrop",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "assocctx",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "repmsg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ownerip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "maxver",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "minver",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "nbname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "recordip",
        kind: FieldKind::Ipv4,
    },
];

/// Parses a `winsrepl` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_winsrepl_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Winsrepl, "winsrepl", FIELDS, input)
}

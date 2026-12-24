//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ocfs2` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ocfs2`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pad",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sysstatus",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "key",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ocfs2` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ocfs2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ocfs2, "ocfs2", FIELDS, input)
}

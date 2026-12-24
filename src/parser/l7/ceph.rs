//! Ceph Messenger v1 Protocol (`ceph`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ceph` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ceph`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "banner",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "nodetype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "connectseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "globalseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "features",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "hosttype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serveraddr",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "clientaddr",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ceph` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ceph_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ceph, "ceph", FIELDS, input)
}

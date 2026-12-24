//! Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `msnlb` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `msnlb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "signature",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clusterip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hostip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "myhostid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "defaulthostid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "convstate",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "portrules",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hostcode",
        kind: FieldKind::U32,
    },
];

/// Parses a `msnlb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_msnlb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Msnlb, "msnlb", FIELDS, input)
}

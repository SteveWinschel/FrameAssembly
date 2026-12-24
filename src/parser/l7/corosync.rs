//! Corosync Totemnet Cluster Transport (`corosync`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `corosync` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `corosync`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hashdigest",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "salt",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cryptotype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cryptokey",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `corosync` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_corosync_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Corosync, "corosync", FIELDS, input)
}

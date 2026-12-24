//! HyperSCSI (SCSI over Ethernet) (`hyperscsi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hyperscsi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hyperscsi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fragno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "devid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lun",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
];

/// Parses a `hyperscsi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hyperscsi_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hyperscsi, "hyperscsi", FIELDS, input)
}

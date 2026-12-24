//! VMware ESXi Heartbeat (`vmwarehb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vmwarehb` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vmwarehb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "buildnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serverid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostkey",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "changegen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "specgen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bundlever",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hbcounter",
        kind: FieldKind::U32,
    },
];

/// Parses a `vmwarehb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vmwarehb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vmwarehb, "vmwarehb", FIELDS, input)
}

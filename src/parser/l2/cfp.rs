//! Cisco FabricPath (CFP) (`cfp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cfp` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cfp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ftag",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fpttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcswitch",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstswitch",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcsub",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dstsub",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srclid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstlid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ooo",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dl",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "innersrcmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innerdstmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innerethertype",
        kind: FieldKind::U16,
    },
];

/// Parses a `cfp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cfp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cfp, "cfp", FIELDS, input)
}

//! IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pbb` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pbb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ipcp",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "idei",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "uca",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "res1",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "res2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "isid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bvid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bsrcmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "bdstmac",
        kind: FieldKind::Mac,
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
    FieldSpec {
        name: "cvlan",
        kind: FieldKind::U16,
    },
];

/// Parses a `pbb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pbb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pbb, "pbb", FIELDS, input)
}

//! Cisco MetaData (TrustSec CMD / SGT) (`ciscometadata`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ciscometadata` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ciscometadata`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opttype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sgt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerethertype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innersrcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerdstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "innerproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "innersport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerdport",
        kind: FieldKind::U16,
    },
];

/// Parses a `ciscometadata` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ciscometadata_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ciscometadata, "ciscometadata", FIELDS, input)
}

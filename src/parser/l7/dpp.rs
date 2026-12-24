//! Wi-Fi Device Provisioning Protocol (`dpp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dpp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dpp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "actiontype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "transid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protocolver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "capabilities",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "group",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "codeid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "attrs",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dpp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dpp, "dpp", FIELDS, input)
}

//! Ethereum devp2p RLPx (`devp2p`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `devp2p` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `devp2p`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "authsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "authdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "rlpver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "listenport",
        kind: FieldKind::U16,
    },
];

/// Parses a `devp2p` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_devp2p_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Devp2p, "devp2p", FIELDS, input)
}

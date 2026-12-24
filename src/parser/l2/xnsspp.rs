//! Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xnsspp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xnsspp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "connctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcconn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstconn",
        kind: FieldKind::U16,
    },
];

/// Parses a `xnsspp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xnsspp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xnsspp, "xnsspp", FIELDS, input)
}

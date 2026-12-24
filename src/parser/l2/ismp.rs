//! Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ismp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ismp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "edpver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "edptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "holdtime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
];

/// Parses a `ismp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ismp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ismp, "ismp", FIELDS, input)
}

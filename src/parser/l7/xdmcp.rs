//! X Display Manager Control Protocol (XDMCP) (`xdmcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xdmcp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xdmcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "xdmcpver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "authname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "authdata",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "displaynum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "statusmsg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dispclass",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "manufid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mproto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `xdmcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xdmcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xdmcp, "xdmcp", FIELDS, input)
}

//! IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mrpmsrp` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mrpmsrp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "attrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "listlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "leaveall",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "numvals",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srclassid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srclassprio",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srvid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "framesize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "accumlat",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "event1",
        kind: FieldKind::U8,
    },
];

/// Parses a `mrpmsrp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mrpmsrp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mrpmsrp, "mrpmsrp", FIELDS, input)
}

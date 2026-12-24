//! Nasdaq OUCH Order Entry (`ouch`) Abstract Syntax Tree definitions.
//!
//! Standard: Nasdaq OUCH 4.2 Protocol Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Nasdaq OUCH Order Entry (`ouch`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OuchSpec<'a> {
    /// OUCH message type (O=Enter Order) (`msgtype`, range/enum: `1 ASCII char`).
    pub msgtype: Option<&'a str>,
    /// Client order token (`ordertoken`, range/enum: `14 ASCII bytes`).
    pub ordertoken: Option<&'a str>,
    /// Buy/sell indicator (`buysell`, range/enum: `B|S|T|E`).
    pub buysell: Option<&'a str>,
    /// Order share quantity (`shares`, range/enum: `0..999999`).
    pub shares: Option<u32>,
    /// Security symbol (`stock`, range/enum: `8 ASCII bytes`).
    pub stock: Option<&'a str>,
    /// Price (4 implied decimals) (`price`, range/enum: `0..4294967295`).
    pub price: Option<u32>,
    /// Time in force (seconds) (`tif`, range/enum: `0..99999`).
    pub tif: Option<u32>,
    /// Firm identifier (`firm`, range/enum: `4 ASCII bytes`).
    pub firm: Option<&'a str>,
    /// Display flag (`display`, range/enum: `Y|N|A|I|M|O|Q|S|Z`).
    pub display: Option<&'a str>,
    /// Order capacity (`capacity`, range/enum: `A|O|P|R|W|N`).
    pub capacity: Option<&'a str>,
    /// Intermarket sweep eligibility (`iso`, range/enum: `Y|N|`).
    pub iso: Option<&'a str>,
    /// Minimum execution quantity (`minqty`, range/enum: `0..4294967295`).
    pub minqty: Option<u32>,
    /// Cross type (`crosstype`, range/enum: `N|O|C|H|I`).
    pub crosstype: Option<&'a str>,
}

impl<'a> OuchSpec<'a> {
    /// Applies a single parsed `ouch` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("ordertoken", FieldVal::Str(v)) => self.ordertoken = Some(*v),
            ("buysell", FieldVal::Str(v)) => self.buysell = Some(*v),
            ("shares", FieldVal::U64(v)) => {
                self.shares = Some(u32::try_from(*v).map_err(|_| "shares out of range")?);
            }
            ("stock", FieldVal::Str(v)) => self.stock = Some(*v),
            ("price", FieldVal::U64(v)) => {
                self.price = Some(u32::try_from(*v).map_err(|_| "price out of range")?);
            }
            ("tif", FieldVal::U64(v)) => {
                self.tif = Some(u32::try_from(*v).map_err(|_| "tif out of range")?);
            }
            ("firm", FieldVal::Str(v)) => self.firm = Some(*v),
            ("display", FieldVal::Str(v)) => self.display = Some(*v),
            ("capacity", FieldVal::Str(v)) => self.capacity = Some(*v),
            ("iso", FieldVal::Str(v)) => self.iso = Some(*v),
            ("minqty", FieldVal::U64(v)) => {
                self.minqty = Some(u32::try_from(*v).map_err(|_| "minqty out of range")?);
            }
            ("crosstype", FieldVal::Str(v)) => self.crosstype = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

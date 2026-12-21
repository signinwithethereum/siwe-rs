use core::{
    cmp::Ordering,
    fmt::{self, Display, Formatter},
    str::FromStr,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Debug, PartialEq, Eq)]
/// Wrapper for [OffsetDateTime], meant to enable transitivity of deserialisation and serialisation.
pub struct TimeStamp(String, OffsetDateTime);

impl From<OffsetDateTime> for TimeStamp {
    fn from(t: OffsetDateTime) -> Self {
        Self(t.format(&Rfc3339).expect("Rfc3339 formatting works"), t)
    }
}

impl AsRef<OffsetDateTime> for TimeStamp {
    fn as_ref(&self) -> &OffsetDateTime {
        &self.1
    }
}

impl Display for TimeStamp {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "{}", &self.0)
    }
}

impl FromStr for TimeStamp {
    type Err = time::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // The time crate allows arbitrary separators and maps leap seconds to
        // the preceding nanosecond. SIWE requires T/t and an unambiguous bound.
        use time::error::ParseFromDescription::InvalidComponent;
        if !matches!(s.as_bytes().get(10), Some(b'T' | b't')) {
            return Err(InvalidComponent("separator").into());
        }
        if s.get(17..19) == Some("60") {
            return Err(InvalidComponent("second").into());
        }
        Ok(Self(s.into(), OffsetDateTime::parse(s, &Rfc3339)?))
    }
}

impl PartialEq<OffsetDateTime> for TimeStamp {
    fn eq(&self, other: &OffsetDateTime) -> bool {
        self.partial_cmp(other) == Some(Ordering::Equal)
    }
}

impl PartialOrd<OffsetDateTime> for TimeStamp {
    fn partial_cmp(&self, other: &OffsetDateTime) -> Option<Ordering> {
        // OffsetDateTime truncates the signed fraction to nanoseconds. At
        // equality a nonzero discarded digit puts the bound after the clock.
        let order = self.1.cmp(other);
        if order == Ordering::Equal {
            if let Some((_, fraction)) = self.0.split_once('.') {
                if fraction
                    .bytes()
                    .take_while(u8::is_ascii_digit)
                    .skip(9)
                    .any(|b| b != b'0')
                {
                    return Some(Ordering::Greater);
                }
            }
        }
        Some(order)
    }
}

//! The two classes of object (FS-52, FS-53, FS-55).

use crypthix_types::format_error::FormatError;

/// How an object's chunks are cut and written.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ObjectClass {
    /// Cut with keyed FastCDC (FS-52), compressed where it pays (FS-53), and with keyed blob IDs
    /// when the object has two or more chunks, so an unchanged chunk is reused by the next
    /// version (FS-55).
    Ordinary,
    /// Cut at fixed 1 MiB steps without reading the bytes (FS-52), never compressed, so nothing
    /// in the object shares a compression context with its secrets (T-40), and always with
    /// random blob IDs, so nothing is reused (FS-55, T-85).
    Secret,
}

impl ObjectClass {
    /// The code of the class in a manifest and in an index entry: 0 ordinary, 1 secret (FS-65,
    /// FS-73). The match lists every class, so a class added later fails to compile here until
    /// it has a code, and is never written as another one.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            ObjectClass::Ordinary => 0,
            ObjectClass::Secret => 1,
        }
    }

    /// The class of a code.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] for a code other than 0 and 1.
    pub const fn from_code(code: u64) -> Result<Self, FormatError> {
        match code {
            0 => Ok(ObjectClass::Ordinary),
            1 => Ok(ObjectClass::Secret),
            _ => Err(FormatError::Schema),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_others_are_schema() {
        for class in [ObjectClass::Ordinary, ObjectClass::Secret] {
            assert_eq!(ObjectClass::from_code(class.code()), Ok(class));
        }
        assert_eq!(ObjectClass::from_code(2), Err(FormatError::Schema));
    }
}

//! The class of a path: how its content is stored and who may see it (FS-53, FS-55, T-40).

/// What a path is. The order is the order of care: a path that two rules give different classes
/// takes the greater one.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum PathClass {
    /// An ordinary object: chunked by content, compressed where it pays.
    Ordinary,
    /// An ordinary object that is never compressed: for paths of mixed trust (a mail store, a
    /// chat or app SQLite database, a browser profile, a log) whose chunks would otherwise be
    /// compressed together with data an attacker can inject (T-40, T-85). The writer gives it
    /// `ObjectSealer::without_compression`.
    Uncompressed,
    /// The secret class (FS-55): never compressed, chunked at fixed steps, read with direct I/O,
    /// and denied to every program no rule names.
    Secret,
}

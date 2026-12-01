//! The chunker's window, which is all zero whenever someone else holds it.

use crypthix_crypto::secure_mem::SecretBuf;

use crate::chunk::{ChunkParams, StreamError};

/// A chunking window that is all zero: only [`WipedWindow::new`] and
/// [`StreamChunker::into_window`](crate::chunk::StreamChunker::into_window) make one, so a
/// window that still holds bytes of an earlier object cannot be handed to the next object's
/// reader, whatever that reader's `Read` did with the buffer it was lent.
pub struct WipedWindow(SecretBuf);

impl WipedWindow {
    /// A new zero window of the size of a format 0 chunker, 2 MiB of protected memory.
    ///
    /// # Errors
    ///
    /// [`StreamError::Memory`] if protected memory cannot be allocated.
    pub fn new() -> Result<Self, StreamError> {
        Ok(Self(SecretBuf::try_zeroed(ChunkParams::FORMAT_0.max * 2)?))
    }

    /// The bytes, which are all zero until a chunker takes the window.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Takes a window the chunker has wiped.
    pub(crate) const fn from_wiped(window: SecretBuf) -> Self {
        Self(window)
    }

    /// The buffer, for the chunker that takes it.
    pub(crate) fn into_buffer(self) -> SecretBuf {
        self.0
    }
}

impl std::fmt::Debug for WipedWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WipedWindow({} bytes)", self.0.as_slice().len())
    }
}

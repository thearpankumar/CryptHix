//! Where a tree writer stores the nodes it finishes.

use crypthix_types::format_error::FormatError;

use crate::error::WriteError;
use crate::tree::TreeRef;
use crate::tree::node::{Child, encode_inner};

/// Stores the finished nodes of one tree for a [`TreeWriter`](crate::tree::TreeWriter) and
/// hands back what a parent keeps of each child.
///
/// A plain function `FnMut(level, cbor) -> Result<R, WriteError>` is a placer whose handle is
/// the reference itself: the key table and the path index, whose references name only the blob.
/// The location tree and the pack table need more. A child that shares its parent's pack is
/// written without the pack record (the short form of FS-58), and the record exists only when
/// the pack is final, so which form a parent holds, and so its bytes, is decided when the parent
/// is encoded and not when its child is stored: the handle says where the child lies and the
/// placer encodes the parent.
///
/// The trait is sealed: the placers are the closure form and the crate's own (the location tree
/// and the pack table, which decide placement), since [`Child`] has no accessors outside the
/// crate and an implementation elsewhere could not read what it is given.
pub trait NodePlacer: sealed::Sealed {
    /// The reference that commits to a tree: what the root holds, and in a node what a child
    /// resolves to when it is read.
    type Ref: TreeRef;
    /// What a parent keeps of a stored child until it is encoded.
    type Handle: Clone;

    /// The bytes the cut rule of FS-95 counts for the reference inside this child
    /// ([`TreeRef::cut_len`]): they never depend on where the child was stored.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests too deep.
    fn cut_len(&self, handle: &Self::Handle) -> Result<usize, FormatError>;

    /// The handle of a node of the base root's own verified tree that a new parent keeps as it
    /// is (part 7d2): the reference as a reader resolved it, in its full form.
    fn kept(&self, reference: &Self::Ref) -> Self::Handle;

    /// Stores a leaf and returns its handle.
    ///
    /// # Errors
    ///
    /// Whatever stops the node being stored.
    fn place_leaf(&mut self, cbor: &[u8]) -> Result<Self::Handle, WriteError>;

    /// The CBOR of an inner node of `children`. The placer decides here where the node will
    /// lie, so it can write each child in the form that place needs; the node is then checked
    /// against the reader's rules and handed to [`place_inner`](Self::place_inner), which
    /// stores exactly these bytes where this call decided.
    ///
    /// # Errors
    ///
    /// Whatever stops the node being encoded.
    fn encode_inner(
        &mut self,
        level: u8,
        children: &[Child<Self::Handle>],
    ) -> Result<Vec<u8>, WriteError>;

    /// A reference that stands for the node [`encode_inner`](Self::encode_inner) just encoded,
    /// for the reader's checks on its bytes before it is stored (a short child resolves
    /// against it); `None` where no child can be short.
    fn parent_stub(&self) -> Option<Self::Ref>;

    /// Stores the inner node whose bytes [`encode_inner`](Self::encode_inner) returned.
    ///
    /// # Errors
    ///
    /// Whatever stops the node being stored.
    fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<Self::Handle, WriteError>;

    /// Called when an edit gives up after it stored nodes and the tree is built whole instead:
    /// everything this placer stored so far belongs to no tree. A placer that keeps a record of
    /// what it stored says so here; the default keeps none.
    fn abandon(&mut self) {}

    /// The reference to the root of the tree: the full form, which a root file or any place
    /// outside a node must carry.
    ///
    /// # Errors
    ///
    /// Whatever stops the root's pack being final.
    fn finish_root(&mut self, handle: Self::Handle) -> Result<Self::Ref, WriteError>;
}

/// The private supertrait that keeps [`NodePlacer`] to this crate's placers.
pub(crate) mod sealed {
    use crate::error::WriteError;
    use crate::tree::TreeRef;

    /// Implemented for closure placers and the crate's own placers only.
    pub trait Sealed {}

    impl<R, F> Sealed for F
    where
        R: TreeRef,
        F: FnMut(u8, &[u8]) -> Result<R, WriteError>,
    {
    }
}

impl<R, F> NodePlacer for F
where
    R: TreeRef,
    F: FnMut(u8, &[u8]) -> Result<R, WriteError>,
{
    type Ref = R;
    type Handle = R;

    fn cut_len(&self, handle: &R) -> Result<usize, FormatError> {
        handle.cut_len()
    }

    fn kept(&self, reference: &R) -> R {
        reference.clone()
    }

    fn place_leaf(&mut self, cbor: &[u8]) -> Result<R, WriteError> {
        self(0, cbor)
    }

    fn encode_inner(&mut self, level: u8, children: &[Child<R>]) -> Result<Vec<u8>, WriteError> {
        Ok(encode_inner(level, children)?)
    }

    fn parent_stub(&self) -> Option<R> {
        None
    }

    fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<R, WriteError> {
        self(level, cbor)
    }

    fn finish_root(&mut self, handle: R) -> Result<R, WriteError> {
        Ok(handle)
    }
}

/// A placer lent for one attempt, so an edit that fails can be followed by a rebuild through the
/// same placer.
pub(crate) struct Lent<'a, P>(pub(crate) &'a mut P);

impl<P: NodePlacer> sealed::Sealed for Lent<'_, P> {}

impl<P: NodePlacer> NodePlacer for Lent<'_, P> {
    type Ref = P::Ref;
    type Handle = P::Handle;

    fn cut_len(&self, handle: &Self::Handle) -> Result<usize, FormatError> {
        self.0.cut_len(handle)
    }

    fn kept(&self, reference: &Self::Ref) -> Self::Handle {
        self.0.kept(reference)
    }

    fn place_leaf(&mut self, cbor: &[u8]) -> Result<Self::Handle, WriteError> {
        self.0.place_leaf(cbor)
    }

    fn encode_inner(
        &mut self,
        level: u8,
        children: &[Child<Self::Handle>],
    ) -> Result<Vec<u8>, WriteError> {
        self.0.encode_inner(level, children)
    }

    fn parent_stub(&self) -> Option<Self::Ref> {
        self.0.parent_stub()
    }

    fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<Self::Handle, WriteError> {
        self.0.place_inner(level, cbor)
    }

    fn abandon(&mut self) {
        self.0.abandon();
    }

    fn finish_root(&mut self, handle: Self::Handle) -> Result<Self::Ref, WriteError> {
        self.0.finish_root(handle)
    }
}

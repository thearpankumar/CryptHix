//! The edit of one level: the old nodes the changes touch are cut again from a place where the
//! cut rule has no memory, up to the first node start where the new cuts meet the old ones.

use std::collections::{BTreeMap, HashSet};
use std::iter::Peekable;
use std::rc::Rc;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;

use crate::blob::SplitKey;
use crate::error::WriteError;
use crate::tree::edit::Avoid;
use crate::tree::edit::old_levels::{OldLevels, Rec, child_rec};
use crate::tree::node::{Body, Child, Node, child_len_with, encode_leaf, entry_len};
use crate::tree::open_node::OpenNode;
use crate::tree::split_rule::is_candidate;
use crate::tree::{NodeLimits, NodePlacer, NodeSource, RebuildError, TreeEntry, TreeRef, TreeRoot};

/// An item of a level: an entry at level 0, a child above. A child that comes from an old node
/// remembers the blob it names, to tell a new node that equals an old one.
pub(crate) enum Item<E, R, H> {
    Entry(E),
    Kid { child: Child<H>, old: Option<R> },
}

pub(super) type Changes<E, R, H> = BTreeMap<Vec<u8>, Option<Item<E, R, H>>>;

/// The changes of a level in key order, as a stream: the changes of level 0 are not held (a
/// removal or a rename of a folder is one change for each entry in it), those of the levels above
/// are the nodes the level below replaced.
pub(super) type LevelChanges<'a, E, R, H> =
    Box<dyn Iterator<Item = (Vec<u8>, Option<Item<E, R, H>>)> + 'a>;

/// The changes of a level not applied yet, in key order.
type Pending<'a, E, R, H> = Peekable<LevelChanges<'a, E, R, H>>;

/// The whole new level: each node and, for an old node that came out the same, its record.
pub(super) type Whole<R, H> = Vec<(Child<H>, Option<Rec<R>>)>;

/// What editing one level made.
pub(super) struct LevelOut<E, R, H> {
    /// The changes of the level above: old nodes removed and new nodes added.
    pub(super) next: Changes<E, R, H>,
    /// The whole new level, when the edit covered all of it, with whether each node is an old
    /// node that came out the same.
    pub(super) whole: Option<Whole<R, H>>,
    /// The level would be one node with a single child, so the tree has no such node: the child
    /// of an old node that stays is the root instead (FS-95 item 5: a root has at least two
    /// children).
    pub(super) lone: Option<Item<E, R, H>>,
}

/// What a region has done so far: the node it has open, the items passed since its last change,
/// and whether it changed anything.
#[derive(Clone, Copy)]
struct Run<'a, E, R, H> {
    open: &'a OpenNode<Item<E, R, H>>,
    since_change: usize,
    touched: bool,
}

/// A node of the new level: placed, or an old node that came out the same (`kept`, as its parent
/// in the old tree shows it).
struct Emitted<R, H> {
    child: Child<H>,
    kept: Option<Rec<R>>,
}

/// The old nodes a region read and has not finished with, by first key: a node is dropped once
/// a node that starts at its first key or after has been emitted, since no later node of the
/// region can equal it. A region that changes a whole level so holds the nodes of one emitted
/// node and not the level.
type Olds<E, R> = BTreeMap<Vec<u8>, (Rec<R>, Rc<Node<E, R>>)>;

fn write_err<T>(result: Result<T, impl Into<WriteError>>) -> Result<T, RebuildError> {
    result.map_err(|error| RebuildError::Write(error.into()))
}

pub(super) struct LevelEditor<'o, 'r, 'k, E, R, S, P: NodePlacer> {
    old: &'o mut OldLevels<'r, 'k, E, R, S>,
    placer: P,
    split: &'o SplitKey,
    limits: NodeLimits,
    active: Epoch,
    /// Nodes of the old tree that must not be kept for another reason than the epoch: they lie
    /// in a pack that the root lists as a garbage-collection candidate (FS-91).
    avoid: Avoid<'o, R>,
    /// The most old nodes a region held at once (what a test reads to show that a change of a
    /// whole level holds a few nodes and not the level).
    #[cfg(test)]
    pub(super) peak_olds: usize,
}

impl<'o, 'r, 'k, E, R, S, P> LevelEditor<'o, 'r, 'k, E, R, S, P>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    pub(super) fn new(
        old: &'o mut OldLevels<'r, 'k, E, R, S>,
        placer: P,
        split: &'o SplitKey,
        limits: NodeLimits,
        active: Epoch,
    ) -> Self {
        #[cfg(test)]
        crate::tree::fault::start_edit();
        Self {
            old,
            placer,
            split,
            limits,
            active,
            avoid: None,
            #[cfg(test)]
            peak_olds: 0,
        }
    }

    /// Refuses to keep a node that `avoid` names: the edit gives up and the tree is built whole.
    pub(super) fn avoiding(mut self, avoid: Avoid<'o, R>) -> Self {
        self.avoid = avoid;
        self
    }

    /// The changes of level 0 that change something. A change that changes nothing (a removal of
    /// a key the tree does not hold, an entry equal to the one there, byte for byte) is found
    /// from the leaf that would hold the key, read through the reader's checks, and dropped, so
    /// it costs the nodes of its own path and never starts a region that would run on to the
    /// end of the level looking for old cuts.
    pub(super) fn real_changes(
        &mut self,
        changes: impl Iterator<Item = (Vec<u8>, Option<E>)>,
    ) -> Result<BTreeMap<Vec<u8>, Option<E>>, RebuildError> {
        let mut real = BTreeMap::new();
        for (key, change) in changes {
            let rec = self.old.descend(0, &key)?;
            let node = self.old.node(0, &rec)?;
            let Body::Leaf(entries) = &node.body else {
                return Err(WriteError::Format(FormatError::Merkle).into());
            };
            let found = entries.binary_search_by(|entry| entry.key().as_ref().cmp(key.as_slice()));
            let same = match (&change, found) {
                (None, Err(_)) => true,
                (Some(new), Ok(at)) => {
                    write_err(encode_leaf(std::slice::from_ref(new)))?
                        == write_err(encode_leaf(std::slice::from_ref(&entries[at])))?
                }
                _ => false,
            };
            if !same {
                real.insert(key, change);
            }
        }
        Ok(real)
    }

    /// Applies `changes` to the nodes of `level`.
    pub(super) fn edit_level(
        &mut self,
        level: u8,
        changes: LevelChanges<'_, E, R, P::Handle>,
    ) -> Result<LevelOut<E, R, P::Handle>, RebuildError> {
        let mut changes = changes.peekable();
        let mut next: Changes<E, R, P::Handle> = BTreeMap::new();
        let mut regions = 0usize;
        let mut whole: Option<Whole<R, P::Handle>> = None;
        let beyond = level > self.old.root_level();
        while let Some((first, _)) = changes.peek() {
            let first = first.clone();
            let start = if beyond {
                None
            } else {
                Some(self.start_of(level, &first)?)
            };
            let at_front = match &start {
                Some(rec) => self.old.prev(level, rec)?.is_none(),
                None => true,
            };
            let solo = regions == 0 && at_front;
            let region = self.region(level, start.as_ref(), solo, &mut changes)?;
            if let Some(lone) = region.lone {
                // The level is that one item: nothing else of it exists.
                return Ok(LevelOut {
                    next: BTreeMap::new(),
                    whole: None,
                    lone: Some(lone),
                });
            }
            regions += 1;
            if regions == 1 && at_front && region.exhausted {
                whole = Some(
                    region
                        .emitted
                        .iter()
                        .map(|e| (e.child.clone(), e.kept.clone()))
                        .collect(),
                );
            }
            let kept: HashSet<&[u8]> = region
                .emitted
                .iter()
                .filter(|e| e.kept.is_some())
                .map(|e| e.child.first_key.as_slice())
                .collect();
            for rec in &region.olds {
                if !kept.contains(rec.first_key.as_slice()) {
                    next.insert(rec.first_key.clone(), None);
                }
            }
            for emitted in region.emitted {
                if emitted.kept.is_none() {
                    next.insert(
                        emitted.child.first_key.clone(),
                        Some(Item::Kid {
                            child: emitted.child,
                            old: None,
                        }),
                    );
                }
            }
        }
        if regions != 1 {
            whole = None;
        }
        // Above the old root there are no old nodes to leave in place: the level above is made
        // of the whole new level, kept nodes included.
        if let Some(nodes) = &whole
            && level >= self.old.root_level()
        {
            next = nodes
                .iter()
                .map(|(child, _)| {
                    (
                        child.first_key.clone(),
                        Some(Item::Kid {
                            child: child.clone(),
                            old: None,
                        }),
                    )
                })
                .collect();
        }
        Ok(LevelOut {
            next,
            whole,
            lone: None,
        })
    }

    /// The first node of the region a change at `key` starts: the node that holds it, and as
    /// many nodes before it as it takes to reach a node whose end is a natural cut (or the start
    /// of the level), where the rule has no memory: the count of items since the last candidate
    /// is 0 (FS-95 item 9).
    fn start_of(&mut self, level: u8, key: &[u8]) -> Result<Rec<R>, RebuildError> {
        let mut start = self.old.descend(level, key)?;
        while let Some(prev) = self.old.prev(level, &start)? {
            if self.ends_naturally(level, &prev)? {
                break;
            }
            start = prev;
        }
        Ok(start)
    }

    /// Whether the node `rec` ends in a natural cut that the node alone proves: its last item is a
    /// candidate and at least `min_items` items have passed since the candidate before it. A
    /// node that does not show it (a short node with no other candidate) is taken as ending in a
    /// forced cut, which only makes the region start earlier.
    fn ends_naturally(&mut self, level: u8, rec: &Rec<R>) -> Result<bool, RebuildError> {
        let node = self.old.node(level, rec)?;
        let keys: Vec<Vec<u8>> = match &node.body {
            Body::Leaf(entries) => entries.iter().map(|e| e.key().into_owned()).collect(),
            Body::Inner(children) => children.iter().map(|c| c.first_key.clone()).collect(),
        };
        let words: Vec<bool> = keys
            .iter()
            .map(|key| is_candidate(self.limits, self.split.word(level, key)))
            .collect();
        let Some((last, earlier)) = words.split_last() else {
            return Ok(false);
        };
        if !*last {
            return Ok(false);
        }
        Ok(match earlier.iter().rposition(|candidate| *candidate) {
            Some(index) => words.len() - 1 - index >= self.limits.min_items,
            None => words.len() >= self.limits.min_items,
        })
    }

    fn item_key(item: &Item<E, R, P::Handle>) -> Vec<u8> {
        match item {
            Item::Entry(entry) => entry.key().into_owned(),
            Item::Kid { child, .. } => child.first_key.clone(),
        }
    }

    fn item_len(&self, item: &Item<E, R, P::Handle>) -> Result<usize, RebuildError> {
        match item {
            Item::Entry(entry) => write_err(entry_len(entry)),
            Item::Kid { child, .. } => write_err(
                self.placer
                    .cut_len(&child.reference)
                    .and_then(|len| child_len_with(child.first_key.len(), child.count, len)),
            ),
        }
    }

    /// What a new parent keeps of a node of the old tree, which must name the active epoch:
    /// a node cut under another epoch's key is not reused (FS-95 item 6).
    fn keep(&self, reference: &R) -> Result<P::Handle, RebuildError> {
        #[cfg(test)]
        if crate::tree::fault::refuse_keep(E::KIND) {
            return Err(RebuildError::OtherEpoch);
        }
        if reference.blob().epoch != Some(self.active) {
            return Err(RebuildError::OtherEpoch);
        }
        if let Some(avoid) = self.avoid
            && avoid(reference)?
        {
            return Err(RebuildError::OtherEpoch);
        }
        Ok(self.placer.kept(reference))
    }

    /// The items of an old node.
    fn old_items(&self, node: &Node<E, R>) -> Result<Vec<Item<E, R, P::Handle>>, RebuildError> {
        match &node.body {
            Body::Leaf(entries) => Ok(entries.iter().cloned().map(Item::Entry).collect()),
            Body::Inner(children) => children
                .iter()
                .map(|child| {
                    Ok(Item::Kid {
                        child: Child {
                            first_key: child.first_key.clone(),
                            reference: self.keep(&child.reference)?,
                            count: child.count,
                        },
                        old: Some(child.reference.clone()),
                    })
                })
                .collect(),
        }
    }

    /// Cuts again the old nodes from `start` on, with `changes` applied, until the new cuts meet
    /// the old ones or the level ends.
    fn region(
        &mut self,
        level: u8,
        start: Option<&Rec<R>>,
        solo: bool,
        changes: &mut Pending<'_, E, R, P::Handle>,
    ) -> Result<Region<E, R, P::Handle>, RebuildError> {
        let mut open: OpenNode<Item<E, R, P::Handle>> = OpenNode::new();
        let mut emitted: Vec<Emitted<R, P::Handle>> = Vec::new();
        let mut olds: Olds<E, R> = BTreeMap::new();
        let mut old_recs: Vec<Rec<R>> = Vec::new();
        let mut since_change = 0usize;
        let mut touched = false;
        let mut exhausted = true;
        let mut current = start.cloned();
        let mut first_node = true;
        while let Some(rec) = current.take() {
            let node = self.old.node(level, &rec)?;
            let items = self.old_items(&node)?;
            if !first_node
                && self.meets_old(
                    level,
                    &rec,
                    &items,
                    &Run {
                        open: &open,
                        since_change,
                        touched,
                    },
                    changes,
                )?
            {
                exhausted = false;
                break;
            }
            first_node = false;
            olds.insert(rec.first_key.clone(), (rec.clone(), Rc::clone(&node)));
            #[cfg(test)]
            {
                self.peak_olds = self.peak_olds.max(olds.len());
            }
            old_recs.push(rec.clone());
            for item in items {
                let key = Self::item_key(&item);
                while changes.peek().is_some_and(|(k, _)| *k < key) {
                    if let Some((_, Some(added))) = changes.next() {
                        self.push(level, &mut open, &mut emitted, &mut olds, added)?;
                        since_change = 0;
                        touched = true;
                    }
                }
                if changes.peek().is_some_and(|(k, _)| *k == key) {
                    if let Some((_, replacement)) = changes.next() {
                        if let Some(replacement) = replacement {
                            self.push(level, &mut open, &mut emitted, &mut olds, replacement)?;
                        }
                        since_change = 0;
                        touched = true;
                    }
                } else {
                    self.push(level, &mut open, &mut emitted, &mut olds, item)?;
                    since_change = since_change.saturating_add(1);
                }
            }
            current = self.old.next(level, &rec)?;
            // Only an old node that starts where the open node starts, or where the next item
            // will start, can equal a node that is emitted from here on: the open node is the
            // next one emitted and the item after it starts the one after. Every other old node
            // is let go, so a stretch of old nodes that is removed or rewritten whole holds the
            // nodes of one emitted node, and not every node of the stretch until one is emitted
            // after it.
            let upcoming = [
                current.as_ref().map(|next| next.first_key.clone()),
                changes.peek().map(|(key, _)| key.clone()),
            ]
            .into_iter()
            .flatten()
            .min();
            let mut wanted: Olds<E, R> = BTreeMap::new();
            if let Some(first) = open.items().first().map(Self::item_key)
                && let Some(held) = olds.remove(&first)
            {
                wanted.insert(first, held);
            }
            if let Some(upcoming) = upcoming {
                wanted.append(&mut olds.split_off(&upcoming));
            }
            olds = wanted;
        }
        if exhausted {
            for (_, change) in changes.by_ref() {
                if let Some(added) = change {
                    self.push(level, &mut open, &mut emitted, &mut olds, added)?;
                }
            }
        }
        let mut lone = None;
        if open.len() > 0 {
            let mut items = open.take();
            // The only node of the whole level, with one child: it is not written, its child is
            // the root.
            if solo && level > 0 && exhausted && emitted.is_empty() && items.len() == 1 {
                lone = items.pop();
            } else {
                emitted.push(self.emit(level, items, &olds)?);
            }
        }
        Ok(Region {
            emitted,
            olds: old_recs,
            exhausted,
            lone,
        })
    }

    /// Whether the new cuts meet the old ones at the start of the old node `rec`, whose items
    /// are `items`, so that the region ends before it and every node from it on is the same
    /// node (FS-95 item 9). All of these must hold:
    /// - something changed in the region, and at least `min_items` items have passed since the
    ///   last change, so the count of items since the last candidate is the same in the new tree
    ///   and the old (it counts to the minimum and stops);
    /// - no pending change lies before the node;
    /// - the new tree has a cut here: its open node is empty, closed by a natural cut, or the
    ///   node's first item would not fit it;
    /// - the next change's own region starts after this node, so the two regions do not share a
    ///   node.
    ///
    /// The last condition alone keeps two regions from sharing a node; the first two (a change
    /// made in the region, and none pending before the node) are implied by it and kept as cheap
    /// guards. A region that has changed nothing started at a node before the change's own, so
    /// the start of the next change's run is that node or an earlier one, and the last condition
    /// refuses; a change pending before the node starts its run at or before the node, and it
    /// refuses too. Dropping either guard would make a second region cut again nodes of the first
    /// from their old content, which comes out as kept nodes: the same tree, the same nodes
    /// written, the same reads (the cache of old nodes answers), so no test can tell them apart.
    fn meets_old(
        &mut self,
        level: u8,
        rec: &Rec<R>,
        items: &[Item<E, R, P::Handle>],
        run: &Run<'_, E, R, P::Handle>,
        changes: &mut Pending<'_, E, R, P::Handle>,
    ) -> Result<bool, RebuildError> {
        let Run {
            open,
            since_change,
            touched,
        } = *run;
        if !touched || since_change < self.limits.min_items {
            return Ok(false);
        }
        if changes
            .peek()
            .is_some_and(|(key, _)| key.as_slice() < rec.first_key.as_slice())
        {
            return Ok(false);
        }
        let Some(first) = items.first() else {
            return Ok(false);
        };
        let len = self.item_len(first)?;
        if open.len() > 0 && !open.cut_before(len, self.limits) {
            return Ok(false);
        }
        if let Some((key, _)) = changes.peek() {
            let key = key.clone();
            let next_start = self.start_of(level, &key)?;
            if next_start.first_key.as_slice() <= rec.first_key.as_slice() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Adds an item to the open node, closing it first if the item starts the next node.
    fn push(
        &mut self,
        level: u8,
        open: &mut OpenNode<Item<E, R, P::Handle>>,
        emitted: &mut Vec<Emitted<R, P::Handle>>,
        olds: &mut Olds<E, R>,
        item: Item<E, R, P::Handle>,
    ) -> Result<(), RebuildError> {
        let len = self.item_len(&item)?;
        if open.cut_before(len, self.limits) {
            let items = open.take();
            let node = self.emit(level, items, olds)?;
            // No later node starts at or before this one's first key.
            let mut after = node.child.first_key.clone();
            after.push(0);
            *olds = olds.split_off(&after);
            emitted.push(node);
        }
        if !open.fits(len, self.limits) {
            return Err(WriteError::Format(FormatError::Limit).into());
        }
        let word = self.split.word(level, &Self::item_key(&item));
        open.add(item, len, word, self.limits);
        Ok(())
    }

    /// A finished node of the new level: an old node if it came out the same, else stored.
    fn emit(
        &mut self,
        level: u8,
        items: Vec<Item<E, R, P::Handle>>,
        olds: &Olds<E, R>,
    ) -> Result<Emitted<R, P::Handle>, RebuildError> {
        if level == 0 {
            let mut entries: Vec<E> = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Item::Entry(entry) => entries.push(entry),
                    Item::Kid { .. } => return Err(WriteError::Format(FormatError::Merkle).into()),
                }
            }
            #[cfg(test)]
            E::alter_kept(&mut entries);
            let bytes = write_err(encode_leaf(&entries))?;
            let first_key = entries
                .first()
                .map_or_else(Vec::new, |entry| entry.key().into_owned());
            if let Some((rec, node)) = olds.get(&first_key)
                && let Body::Leaf(old_entries) = &node.body
                && write_err(encode_leaf(old_entries))? == bytes
            {
                return self.kept(rec);
            }
            write_err(Node::<E, R>::decode_with(&bytes, 0, self.limits))?;
            let count = entries.len() as u64;
            #[cfg(test)]
            crate::tree::fault::note_placed();
            let reference = write_err(self.placer.place_leaf(&bytes))?;
            return Ok(Emitted {
                child: Child {
                    first_key,
                    reference,
                    count,
                },
                kept: None,
            });
        }
        let mut children: Vec<Child<P::Handle>> = Vec::with_capacity(items.len());
        let mut origins: Vec<Option<R>> = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Item::Kid { child, old } => {
                    children.push(child);
                    origins.push(old);
                }
                Item::Entry(_) => return Err(WriteError::Format(FormatError::Merkle).into()),
            }
        }
        let first_key = children
            .first()
            .map_or_else(Vec::new, |child| child.first_key.clone());
        if let Some((rec, node)) = olds.get(&first_key)
            && let Body::Inner(old_children) = &node.body
            && old_children.len() == children.len()
            && old_children
                .iter()
                .zip(children.iter().zip(&origins))
                .all(|(old, (new, origin))| {
                    // The count comparison is implied by the blob comparison below: a child with
                    // the blob of the old child is that node (the blob ID is random per seal and
                    // `blob_hash` commits to the bytes), whose count the reader checked against
                    // its content, and a new parent takes a kept child's count from the old
                    // record. It stays as a cheap check of the proof, which no test can break
                    // without breaking the blob comparison too.
                    old.first_key == new.first_key
                        && old.count == new.count
                        && origin.as_ref().map(|r| *r.blob()) == Some(*old.reference.blob())
                })
        {
            return self.kept(rec);
        }
        let bytes = write_err(self.placer.encode_inner(level, &children))?;
        let stub = self.placer.parent_stub();
        let node = write_err(Node::<E, R>::decode_under(
            &bytes,
            level,
            self.limits,
            stub.as_ref(),
        ))?;
        #[cfg(test)]
        crate::tree::fault::note_placed();
        let reference = write_err(self.placer.place_inner(level, &bytes))?;
        Ok(Emitted {
            child: Child {
                first_key,
                reference,
                count: node.count,
            },
            kept: None,
        })
    }

    fn kept(&self, rec: &Rec<R>) -> Result<Emitted<R, P::Handle>, RebuildError> {
        Ok(Emitted {
            child: Child {
                first_key: rec.first_key.clone(),
                reference: self.keep(&rec.reference)?,
                count: rec.count,
            },
            kept: Some(rec.clone()),
        })
    }

    /// The root that commits to a new node of `level`.
    pub(super) fn root_of(
        &mut self,
        level: u8,
        node: &Child<P::Handle>,
    ) -> Result<TreeRoot<R>, RebuildError> {
        let reference = write_err(self.placer.finish_root(node.reference.clone()))?;
        Ok(TreeRoot::new(reference, level, node.count))
    }

    /// The root when the level `level + 1` would be one node with one child: that child, a node
    /// at `level`. An old node stays as it is (and so does its only child, and theirs: each is
    /// the only node of its level, so the root is the lowest of them); a new node was placed
    /// already.
    pub(super) fn lone_root(
        &mut self,
        level: u8,
        item: Item<E, R, P::Handle>,
    ) -> Result<TreeRoot<R>, RebuildError> {
        let Item::Kid { child, old } = item else {
            return Err(WriteError::Format(FormatError::Merkle).into());
        };
        let Some(reference) = old else {
            return self.root_of(level, &child);
        };
        self.kept_root(
            level,
            Rec {
                first_key: child.first_key,
                reference,
                count: child.count,
                hi: None,
            },
        )
    }

    /// The root when a node `rec` of the old tree at `level` is the whole new level: the node
    /// itself, or the lowest node below it that is the only node of its level (a root has at
    /// least two children, FS-95 item 5, so a node with one child is not a root and the child
    /// is). The nodes below the one read here are read from the old tree.
    pub(super) fn kept_root(
        &mut self,
        level: u8,
        rec: Rec<R>,
    ) -> Result<TreeRoot<R>, RebuildError> {
        let mut level = level;
        let mut rec = rec;
        while level > 0 {
            let node = self.old.node(level, &rec)?;
            match &node.body {
                Body::Inner(children) if children.len() == 1 => {
                    rec = child_rec(children, 0, None);
                    level -= 1;
                }
                _ => break,
            }
        }
        let handle = self.keep(&rec.reference)?;
        let reference = write_err(self.placer.finish_root(handle))?;
        Ok(TreeRoot::new(reference, level, rec.count))
    }

    /// The root of the empty tree: one empty leaf.
    pub(super) fn empty_root(&mut self) -> Result<TreeRoot<R>, RebuildError> {
        let bytes = write_err(encode_leaf::<E>(&[]))?;
        write_err(Node::<E, R>::decode_with(&bytes, 0, self.limits))?;
        let handle = write_err(self.placer.place_leaf(&bytes))?;
        let reference = write_err(self.placer.finish_root(handle))?;
        Ok(TreeRoot::new(reference, 0, 0))
    }
}

/// What one region made.
struct Region<E, R, H> {
    emitted: Vec<Emitted<R, H>>,
    lone: Option<Item<E, R, H>>,
    olds: Vec<Rec<R>>,
    /// Whether the region ran to the end of the level.
    exhausted: bool,
}

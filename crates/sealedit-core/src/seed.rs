//! Seed tree types and parent-child path resolution.
//!
//! The configuration file records parent-child relationships between 16-byte
//! seeds. A recorded direct child of the root key has no parent seed; walking
//! upward through recorded parents reaches that implicit root and reverses
//! into a root-to-target seed path.

use std::collections::{HashMap, HashSet};

use crate::error::{Error, Result};
use crate::header::SEED_LEN;
use crate::types::MAX_NODE_DEPTH;

/// 16-byte seed identifying a node in the configured seed tree.
pub type Seed = [u8; SEED_LEN];

/// Parent-child status of a seed recorded in the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedParent {
    /// The seed is a recorded direct child of the root key.
    Root,
    /// The seed has a recorded parent seed.
    Parent(Seed),
    /// The seed is not present in the configuration.
    Missing,
}

/// Read-only view of the parent-child seed relationships from configuration.
pub trait SeedTree {
    /// Return the recorded parent of `seed`, [`SeedParent::Root`] for a
    /// recorded direct child of the root key, or [`SeedParent::Missing`] if
    /// `seed` is unknown.
    fn parent_of(&self, seed: &Seed) -> SeedParent;
}

/// In-memory seed tree holding the parent-child relationships from config.
#[derive(Clone, Debug, Default)]
pub struct ConfigSeedTree {
    parents: HashMap<Seed, SeedParent>,
}

impl ConfigSeedTree {
    /// Create an empty seed tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `parent` for `seed`, or `None` when `seed` is a direct child of
    /// the root key.
    pub fn insert(&mut self, seed: Seed, parent: Option<Seed>) {
        let entry = match parent {
            Some(parent) => SeedParent::Parent(parent),
            None => SeedParent::Root,
        };
        self.parents.insert(seed, entry);
    }
}

impl SeedTree for ConfigSeedTree {
    fn parent_of(&self, seed: &Seed) -> SeedParent {
        self.parents
            .get(seed)
            .copied()
            .unwrap_or(SeedParent::Missing)
    }
}

/// Resolve the root-to-`target` seed path from recorded parent-child links.
///
/// Returns [`Error::NodePathMissing`] when `target` or one of its ancestors
/// is absent from the tree, and [`Error::InvalidNodePath`] on a cycle or when
/// the path exceeds [`MAX_NODE_DEPTH`].
pub(crate) fn resolve_path(tree: &impl SeedTree, target: &Seed) -> Result<Vec<Seed>> {
    let mut reversed = Vec::new();
    let mut seen = HashSet::new();
    let mut current = *target;
    loop {
        if !seen.insert(current) {
            return Err(Error::InvalidNodePath);
        }
        reversed.push(current);
        if reversed.len() > MAX_NODE_DEPTH {
            return Err(Error::InvalidNodePath);
        }
        match tree.parent_of(&current) {
            SeedParent::Root => break,
            SeedParent::Parent(parent) => current = parent,
            SeedParent::Missing => return Err(Error::NodePathMissing),
        }
    }
    reversed.reverse();
    Ok(reversed)
}

#[cfg(test)]
mod tests {
    use super::{ConfigSeedTree, Seed, SeedParent, SeedTree, resolve_path};
    use crate::error::Error;
    use crate::types::MAX_NODE_DEPTH;

    fn seed(value: u8) -> Seed {
        [value; 16]
    }

    fn chain(length: usize) -> ConfigSeedTree {
        let mut tree = ConfigSeedTree::new();
        for i in 0..length {
            tree.insert(seed(i as u8), (i > 0).then(|| seed((i - 1) as u8)));
        }
        tree
    }

    #[test]
    fn config_parent_child_links_resolve_the_path_to_parent_seed() {
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x10), None);
        tree.insert(seed(0x20), Some(seed(0x10)));
        tree.insert(seed(0x30), Some(seed(0x20)));

        let path = resolve_path(&tree, &seed(0x30)).expect("resolve config path");
        assert_eq!(path, vec![seed(0x10), seed(0x20), seed(0x30)]);
        assert_eq!(tree.parent_of(&seed(0x30)), SeedParent::Parent(seed(0x20)));
        assert_eq!(tree.parent_of(&seed(0x10)), SeedParent::Root);
        assert_eq!(tree.parent_of(&seed(0xff)), SeedParent::Missing);
    }

    #[test]
    fn missing_seed_or_broken_ancestor_returns_node_path_missing() {
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x20), Some(seed(0x99)));

        assert!(matches!(
            resolve_path(&tree, &seed(0xff)),
            Err(Error::NodePathMissing)
        ));
        assert!(matches!(
            resolve_path(&tree, &seed(0x20)),
            Err(Error::NodePathMissing)
        ));
    }

    #[test]
    fn cycle_returns_invalid_node_path() {
        let mut tree = ConfigSeedTree::new();
        tree.insert(seed(0x10), Some(seed(0x20)));
        tree.insert(seed(0x20), Some(seed(0x10)));

        assert!(matches!(
            resolve_path(&tree, &seed(0x10)),
            Err(Error::InvalidNodePath)
        ));
    }

    #[test]
    fn depth_32_boundary_holds_for_resolved_paths() {
        let at_limit = chain(MAX_NODE_DEPTH);
        let over_limit = chain(MAX_NODE_DEPTH + 1);

        let path =
            resolve_path(&at_limit, &seed((MAX_NODE_DEPTH - 1) as u8)).expect("depth 32 accepted");
        assert_eq!(path.len(), MAX_NODE_DEPTH);
        assert!(matches!(
            resolve_path(&over_limit, &seed(MAX_NODE_DEPTH as u8)),
            Err(Error::InvalidNodePath)
        ));
    }
}

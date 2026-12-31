//! Bounded reuse of immutable, fully verified public history. This cache never
//! publishes peer admission, a live operator approval or a storage-custody grant.
use super::Effective;
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
};

const MAX_ENTRIES: usize = 8;
struct Entry {
    root: String,
    document: Vec<u8>,
    effective: Effective,
}
#[derive(Default)]
struct Cache(VecDeque<Entry>);
impl Cache {
    fn get(&self, root: &str, document: &[u8]) -> Option<Effective> {
        self.0
            .iter()
            .find(|entry| entry.root == root && entry.document == document)
            .map(|entry| entry.effective.clone())
    }
    fn retain(&mut self, root: &str, document: Vec<u8>, effective: &Effective) {
        if document.len() > super::MAX_BYTES || self.get(root, &document).is_some() {
            return;
        }
        if self.0.len() == MAX_ENTRIES {
            self.0.pop_front();
        }
        self.0.push_back(Entry {
            root: root.into(),
            document,
            effective: effective.clone(),
        });
    }
}
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
pub(super) fn get(root: &str, document: &[u8]) -> Option<Effective> {
    CACHE
        .get_or_init(Default::default)
        .lock()
        .ok()?
        .get(root, document)
}
/// Only the full verifier calls this after every revision has succeeded.
pub(super) fn retain(root: &str, document: Vec<u8>, effective: &Effective) {
    if let Ok(mut cache) = CACHE.get_or_init(Default::default).lock() {
        cache.retain(root, document, effective);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_requires_exact_document_and_root_and_evicts_old_history() {
        let (chain, _, root) = super::super::tests::fixture(3);
        let effective = chain.verify(&root).unwrap();
        let mut cache = Cache::default();
        for index in 0..=MAX_ENTRIES {
            cache.retain(&root, vec![index as u8], &effective);
        }
        assert_eq!(cache.0.len(), MAX_ENTRIES);
        assert!(cache.get(&root, &[0]).is_none());
        assert!(cache.get(&root, &[MAX_ENTRIES as u8]).is_some());
        assert!(cache.get(&"a".repeat(96), &[MAX_ENTRIES as u8]).is_none());
        assert!(cache.get(&root, &[MAX_ENTRIES as u8, 0]).is_none());
        cache.retain(&root, vec![0; super::super::MAX_BYTES + 1], &effective);
        assert_eq!(cache.0.len(), MAX_ENTRIES);
    }
}

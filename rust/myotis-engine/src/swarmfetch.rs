//! Checked reads from Swarm (`docs/ideas/swarm-client-plan.md`, part 1): a single-owner
//! chunk by owner and identifier, a content-addressed chunk by address, and a file by its
//! reference. Every chunk is checked against what it was asked for before a byte of it is
//! returned, so a peer can withhold a chunk but not replace it; what the bytes MEAN is for
//! the datasets' own checks (`myotis-swarm-reader`), against data the light client verified.
//!
//! No retries and no fallback here: a caller with another source (the p2p paths) decides
//! from the [`FetchError`] what to do next. A file read takes its deadline; a single chunk
//! is bounded by the node's own chunk timeout, and by whatever its caller wraps around it.

use myotis_swarm::SwarmError;
use myotis_swarm_reader::alloy_primitives::{Address, B256};
use myotis_swarm_reader::{file, soc};
use std::future::Future;
use std::sync::Arc;

/// Where raw chunks come from: the embedded node, or a map in a test.
pub trait RawChunks: Send + Sync + 'static {
    /// As [`myotis_swarm::SwarmNode::chunk`]: the chunk in wire form, `None` when it was not
    /// delivered (which is never proof that it does not exist).
    fn raw(&self, address: [u8; 32], expect_missing: bool) -> impl Future<Output = Result<Option<Vec<u8>>, SwarmError>> + Send;
}

impl RawChunks for myotis_swarm::SwarmNode {
    fn raw(&self, address: [u8; 32], expect_missing: bool) -> impl Future<Output = Result<Option<Vec<u8>>, SwarmError>> + Send {
        self.chunk(address, expect_missing)
    }
}

/// Why a read returned nothing. Only [`FetchError::Invalid`] says the data is wrong;
/// every other one is about this read, and another source may still answer.
#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    /// No peer asked delivered the chunk: missing, withheld, or not published yet.
    NotDelivered,
    /// The node has no usable peers yet (its first seconds): worth asking again shortly.
    NotReady(String),
    /// The node was stopped (Tor routing turned on, the chains went idle).
    Stopped,
    /// The read took longer than the node's own chunk timeout.
    Timeout,
    /// The node failed in another way.
    Failed(String),
    /// A chunk was delivered and is not what was asked for. For a SOC: whoever stored it
    /// under that address, it is not the owner's record.
    Invalid(String),
    /// The file is larger than the caller allows (or than this platform can hold): nothing
    /// below its root was fetched. About the caller's limit, not a fault in the data.
    TooLarge { span: u64, max_len: u64 },
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::NotDelivered => f.write_str("Swarm did not deliver the chunk"),
            FetchError::NotReady(m) => write!(f, "{m}"),
            FetchError::Stopped => f.write_str("the Swarm reader was stopped"),
            FetchError::Timeout => f.write_str("the Swarm read timed out"),
            FetchError::Failed(m) => write!(f, "the Swarm read failed: {m}"),
            FetchError::Invalid(m) => write!(f, "invalid data from Swarm: {m}"),
            FetchError::TooLarge { span, max_len } => write!(f, "a file of {span} bytes on Swarm, at most {max_len} expected"),
        }
    }
}

impl From<SwarmError> for FetchError {
    fn from(e: SwarmError) -> Self {
        match e {
            SwarmError::Stopped => FetchError::Stopped,
            SwarmError::NotReady(m) => FetchError::NotReady(m),
            SwarmError::Timeout => FetchError::Timeout,
            SwarmError::Failed(m) => FetchError::Failed(m),
        }
    }
}

/// Chunks of a file fetched at a time. A reader's node keeps 24 peers
/// (`myotis_swarm::READER_PEERS`); more requests at once only queue behind them.
const PARALLEL: usize = 16;

/// Checked reads through one source.
pub struct Fetcher<S: RawChunks> {
    source: Arc<S>,
}

impl<S: RawChunks> Clone for Fetcher<S> {
    fn clone(&self) -> Self {
        Fetcher { source: Arc::clone(&self.source) }
    }
}

impl<S: RawChunks> Fetcher<S> {
    pub fn new(source: Arc<S>) -> Self {
        Fetcher { source }
    }

    /// The payload of `owner`'s single-owner chunk with `identifier`: its signature recovers
    /// to `owner` and its address is the one asked for. `expect_missing` is for a record
    /// whose absence is an ordinary answer (a slot nothing was published for): fewer peers
    /// are asked.
    pub async fn soc(&self, owner: &Address, identifier: &B256, expect_missing: bool) -> Result<Vec<u8>, FetchError> {
        let address = soc::soc_address(identifier, owner);
        let raw = self.source.raw(address.0, expect_missing).await?.ok_or(FetchError::NotDelivered)?;
        soc::verify(&raw, &address, owner).map_err(|e| FetchError::Invalid(format!("{e:#}")))
    }

    /// The content-addressed chunk at `address`, as `(span, payload)`: it hashes to the
    /// address, and its span is `expected` where the caller knows it (from its parent).
    pub async fn chunk(&self, address: &B256, expected: Option<u64>) -> Result<(u64, Vec<u8>), FetchError> {
        let raw = self.source.raw(address.0, false).await?.ok_or(FetchError::NotDelivered)?;
        file::checked_chunk(&raw, address, expected).map_err(|e| FetchError::Invalid(format!("{e:#}")))
    }

    /// The file at `reference`, joined from its chunk tree, at most `max_len` bytes and read
    /// by `deadline`: a larger one is refused at its root chunk, before anything below it is
    /// fetched. Plain trees only (no erasure coding, no encryption), which is how the
    /// datasets are uploaded. A file costs one request per chunk, so at most about
    /// `max_len / 4096` and the few above them, [`PARALLEL`] at a time; the bytes are held
    /// once, plus the chunks in flight.
    pub async fn file(&self, reference: &B256, max_len: u64, deadline: tokio::time::Instant) -> Result<Vec<u8>, FetchError> {
        // Dropping the read at the deadline drops its `JoinSet`, which ends its tasks.
        tokio::time::timeout_at(deadline, self.join(reference, max_len)).await.unwrap_or(Err(FetchError::Timeout))
    }

    async fn join(&self, reference: &B256, max_len: u64) -> Result<Vec<u8>, FetchError> {
        const LEAF: u64 = 4096;
        let (span, payload) = self.chunk(reference, None).await?;
        if span > max_len {
            return Err(FetchError::TooLarge { span, max_len });
        }
        let len = usize::try_from(span).map_err(|_| FetchError::TooLarge { span, max_len })?;
        // One level of the tree at a time, in file order: `level` holds checked chunks. A
        // leaf can sit beside intermediate chunks (a short last branch is carried up without
        // a parent of its own), so each level keeps its leaves and replaces only the others.
        // Spans are the parents' word, checked on every child, so the levels together never
        // hold more than `span` bytes of leaves.
        let mut level = vec![(span, payload)];
        while level.iter().any(|(span, _)| *span > LEAF) {
            // `None`: a leaf, kept; `Some`: a child to fetch.
            let mut slots: Vec<Option<(B256, u64)>> = Vec::new();
            let mut kept = Vec::new();
            for (span, payload) in level {
                if span <= LEAF {
                    slots.push(None);
                    kept.push((span, payload));
                    continue;
                }
                let spans = file::child_spans(span);
                if payload.len() != 32 * spans.len() {
                    return Err(FetchError::Invalid(format!(
                        "intermediate chunk of {} bytes for {} children",
                        payload.len(),
                        spans.len()
                    )));
                }
                slots.extend(payload.chunks(32).zip(spans).map(|(r, s)| Some((B256::from_slice(r), s))));
            }
            let wanted: Vec<(B256, u64)> = slots.iter().flatten().copied().collect();
            // [`PARALLEL`] reads in flight, the next one started as each ends.
            let mut fetched: Vec<Option<(u64, Vec<u8>)>> = vec![None; wanted.len()];
            let mut reads = tokio::task::JoinSet::new();
            let mut next = 0;
            loop {
                while next < wanted.len() && reads.len() < PARALLEL {
                    let (i, (address, span), this) = (next, wanted[next], self.clone());
                    reads.spawn(async move { (i, this.chunk(&address, Some(span)).await) });
                    next += 1;
                }
                let Some(joined) = reads.join_next().await else { break };
                let (i, read) = joined.map_err(|e| FetchError::Failed(format!("chunk read ended: {e}")))?;
                fetched[i] = Some(read?);
            }
            let (mut kept, mut fetched) = (kept.into_iter(), fetched.into_iter());
            level = slots
                .iter()
                .map(|slot| match slot {
                    None => kept.next().expect("one kept chunk per leaf slot"),
                    Some(_) => fetched.next().flatten().expect("every child of the level was read"),
                })
                .collect();
        }
        let mut out = Vec::with_capacity(len);
        for (_, payload) in level {
            out.extend_from_slice(&payload);
        }
        if out.len() != len {
            return Err(FetchError::Invalid(format!("file {reference} joined to {} bytes, its root says {span}", out.len())));
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use myotis_swarm_reader::alloy_primitives::keccak256;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// Chunks by address, and how often each was asked for.
    #[derive(Default)]
    pub(crate) struct Store {
        pub(crate) chunks: Mutex<HashMap<[u8; 32], Vec<u8>>>,
        pub(crate) asked: Mutex<Vec<[u8; 32]>>,
        pub(crate) fail: Mutex<Option<SwarmError>>,
    }

    impl Store {
        /// Stores the chunk tree of `data`; its reference.
        pub(crate) fn add_file(&self, data: &[u8]) -> B256 {
            let mut chunks = self.chunks.lock().unwrap();
            file::file_tree(data, &mut |address, span, payload| {
                chunks.insert(address.0, file::chunk_wire(span, payload));
                Ok(())
            })
            .unwrap()
        }

        /// Stores `key`'s single-owner chunk with `identifier`; its owner.
        pub(crate) fn add_soc(&self, key: &myotis_core::nodekey::NodeKey, identifier: &B256, payload: &[u8]) -> Address {
            let (owner, wire) = signed_soc(key, identifier, payload);
            self.chunks.lock().unwrap().insert(soc::soc_address(identifier, &owner).0, wire);
            owner
        }
    }

    impl RawChunks for Store {
        fn raw(&self, address: [u8; 32], _expect_missing: bool) -> impl Future<Output = Result<Option<Vec<u8>>, SwarmError>> + Send {
            self.asked.lock().unwrap().push(address);
            let fail = self.fail.lock().unwrap().take();
            let chunk = self.chunks.lock().unwrap().get(&address).cloned();
            async move {
                match fail {
                    Some(e) => Err(e),
                    None => Ok(chunk),
                }
            }
        }
    }

    /// A store holding the chunk tree of `data`, and its reference.
    fn stored(data: &[u8]) -> (Arc<Store>, B256) {
        let store = Store::default();
        let reference = {
            let mut chunks = store.chunks.lock().unwrap();
            file::file_tree(data, &mut |address, span, payload| {
                chunks.insert(address.0, file::chunk_wire(span, payload));
                Ok(())
            })
            .unwrap()
        };
        (Arc::new(store), reference)
    }

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// A deadline no test here reaches.
    pub(crate) fn soon() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(30)
    }

    pub(crate) fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_time().build().unwrap()
    }

    #[test]
    fn a_file_is_joined_from_one_two_and_three_levels() {
        // One chunk; a root over leaves, the last one short; a root over intermediate
        // chunks (more than 128 leaves), the last intermediate one short.
        for n in [0, 1, 4096, 4097, 3 * 4096 + 7, 128 * 4096, 128 * 4096 + 1, 130 * 4096 + 5] {
            let data = bytes(n);
            let (store, reference) = stored(&data);
            let got = rt().block_on(Fetcher::new(store).file(&reference, u64::MAX, soon())).unwrap();
            assert_eq!(got.len(), n);
            assert!(got == data, "a file of {n} bytes came back changed");
        }
    }

    #[test]
    fn a_file_over_the_limit_is_refused_at_its_root() {
        let (store, reference) = stored(&bytes(3 * 4096));
        let e = rt().block_on(Fetcher::new(Arc::clone(&store)).file(&reference, 3 * 4096 - 1, soon())).unwrap_err();
        assert_eq!(e, FetchError::TooLarge { span: 3 * 4096, max_len: 3 * 4096 - 1 });
        assert_eq!(store.asked.lock().unwrap().len(), 1, "nothing below the root is fetched");
        // Exactly the limit is taken.
        assert!(rt().block_on(Fetcher::new(store).file(&reference, 3 * 4096, soon())).is_ok());
    }

    #[test]
    fn a_missing_or_replaced_chunk_fails_the_file() {
        let data = bytes(5 * 4096);
        let (store, reference) = stored(&data);
        let leaf = file::file_reference(&data[4096..2 * 4096]);
        // Replaced by another valid chunk: it does not hash to the address.
        let other = file::chunk_wire(4096, &bytes(4096)[..]);
        let good = store.chunks.lock().unwrap().insert(leaf.0, other).unwrap();
        let e = rt().block_on(Fetcher::new(Arc::clone(&store)).file(&reference, u64::MAX, soon())).unwrap_err();
        assert!(matches!(e, FetchError::Invalid(_)), "{e:?}");
        // Withheld.
        store.chunks.lock().unwrap().remove(&leaf.0);
        let e = rt().block_on(Fetcher::new(Arc::clone(&store)).file(&reference, u64::MAX, soon())).unwrap_err();
        assert_eq!(e, FetchError::NotDelivered);
        // Back: the file reads.
        store.chunks.lock().unwrap().insert(leaf.0, good);
        assert!(rt().block_on(Fetcher::new(store).file(&reference, u64::MAX, soon())).unwrap() == data);
    }

    /// A parent over `children` (address and the span the parent CLAIMS for the whole),
    /// stored; its address.
    fn parent(store: &Store, span: u64, children: &[B256]) -> B256 {
        let payload: Vec<u8> = children.iter().flat_map(|c| c.0).collect();
        let address = myotis_swarm_reader::bmt::cac_address(span, &payload);
        store.chunks.lock().unwrap().insert(address.0, file::chunk_wire(span, &payload));
        address
    }

    fn leaf(store: &Store, data: &[u8]) -> B256 {
        let address = file::file_reference(data);
        store.chunks.lock().unwrap().insert(address.0, file::chunk_wire(data.len() as u64, data));
        address
    }

    #[test]
    fn a_tree_whose_chunks_disagree_with_their_parent_is_refused() {
        let store = Arc::new(Store::default());
        let (full, short) = (leaf(&store, &bytes(4096)), leaf(&store, &bytes(100)));
        let read = |root: B256| rt().block_on(Fetcher::new(Arc::clone(&store)).file(&root, u64::MAX, soon()));
        // Honest: two leaves, the second short.
        assert_eq!(read(parent(&store, 4096 + 100, &[full, short])).unwrap().len(), 4196);
        // The parent says its second child holds 200 bytes; the chunk there is valid and
        // holds 100.
        let e = read(parent(&store, 4096 + 200, &[full, short])).unwrap_err();
        assert!(matches!(e, FetchError::Invalid(_)), "{e:?}");
        // A full leaf where a short one belongs: more bytes than the root's span.
        let e = read(parent(&store, 4096 + 100, &[full, full])).unwrap_err();
        assert!(matches!(e, FetchError::Invalid(_)), "{e:?}");
        // One reference too many, and one too few, for the span.
        for children in [&[full, short, short][..], &[full][..]] {
            let e = read(parent(&store, 4096 + 100, children)).unwrap_err();
            assert!(matches!(e, FetchError::Invalid(_)), "{e:?}");
        }
        // A reference cut short.
        let mut cut = [full.0.to_vec(), short.0[..31].to_vec()].concat();
        let address = myotis_swarm_reader::bmt::cac_address(4196, &cut);
        store.chunks.lock().unwrap().insert(address.0, file::chunk_wire(4196, &cut));
        assert!(matches!(read(address).unwrap_err(), FetchError::Invalid(_)));
        cut.clear();
        // A chunk's own span checked against the caller's word.
        let e = rt().block_on(Fetcher::new(Arc::clone(&store)).chunk(&full, Some(4097))).unwrap_err();
        assert!(matches!(e, FetchError::Invalid(_)), "{e:?}");
    }

    #[test]
    fn a_file_read_ends_at_its_deadline() {
        /// Never answers.
        struct Silent;
        impl RawChunks for Silent {
            fn raw(&self, _: [u8; 32], _: bool) -> impl Future<Output = Result<Option<Vec<u8>>, SwarmError>> + Send {
                std::future::pending()
            }
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
        let e = rt().block_on(Fetcher::new(Arc::new(Silent)).file(&B256::ZERO, u64::MAX, deadline)).unwrap_err();
        assert_eq!(e, FetchError::Timeout);
    }

    #[test]
    fn the_nodes_errors_keep_their_meaning() {
        let (store, reference) = stored(b"x");
        for (from, to) in [
            (SwarmError::Stopped, FetchError::Stopped),
            (SwarmError::Timeout, FetchError::Timeout),
            (SwarmError::NotReady("no peers".into()), FetchError::NotReady("no peers".into())),
            (SwarmError::Failed("boom".into()), FetchError::Failed("boom".into())),
        ] {
            *store.fail.lock().unwrap() = Some(from);
            let e = rt().block_on(Fetcher::new(Arc::clone(&store)).chunk(&reference, None)).unwrap_err();
            assert_eq!(e, to);
        }
    }

    /// A SOC in wire form, signed by `key`.
    pub(crate) fn signed_soc(key: &myotis_core::nodekey::NodeKey, identifier: &B256, payload: &[u8]) -> (Address, Vec<u8>) {
        let owner = Address::from_slice(&keccak256(key.public_key_bytes())[12..]);
        let cac = myotis_swarm_reader::bmt::cac_address(payload.len() as u64, payload);
        let digest = soc::signing_digest(identifier, &cac);
        // EIP-191 personal-sign over the 32-byte digest.
        let mut message = b"\x19Ethereum Signed Message:\n32".to_vec();
        message.extend_from_slice(digest.as_slice());
        let mut signature = key.sign_hash(&keccak256(&message).0).unwrap();
        signature[64] += 27;
        let mut wire = identifier.to_vec();
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        wire.extend_from_slice(payload);
        (owner, wire)
    }

    #[test]
    fn a_soc_is_taken_only_from_its_owner_at_its_address() {
        let key = myotis_core::nodekey::NodeKey::from_secret_bytes(&[7; 32]).unwrap();
        let identifier = keccak256(b"record");
        let (owner, wire) = signed_soc(&key, &identifier, b"payload");
        let store = Arc::new(Store::default());
        let address = soc::soc_address(&identifier, &owner);
        store.chunks.lock().unwrap().insert(address.0, wire.clone());
        let fetch = Fetcher::new(Arc::clone(&store));
        assert_eq!(rt().block_on(fetch.soc(&owner, &identifier, false)).unwrap(), b"payload");
        // Not published: an ordinary miss.
        let other_id = keccak256(b"another record");
        assert_eq!(rt().block_on(fetch.soc(&owner, &other_id, true)).unwrap_err(), FetchError::NotDelivered);
        // Another key's record under the owner's address: refused.
        let stranger = myotis_core::nodekey::NodeKey::from_secret_bytes(&[8; 32]).unwrap();
        let (_, forged) = signed_soc(&stranger, &identifier, b"payload");
        store.chunks.lock().unwrap().insert(address.0, forged);
        assert!(matches!(rt().block_on(fetch.soc(&owner, &identifier, false)).unwrap_err(), FetchError::Invalid(_)));
        // The owner's record of another identifier under this address: refused.
        let (_, moved) = signed_soc(&key, &other_id, b"payload");
        store.chunks.lock().unwrap().insert(address.0, moved);
        assert!(matches!(rt().block_on(fetch.soc(&owner, &identifier, false)).unwrap_err(), FetchError::Invalid(_)));
        // A changed payload under the owner's signature: refused.
        let mut changed = wire;
        *changed.last_mut().unwrap() ^= 1;
        store.chunks.lock().unwrap().insert(address.0, changed);
        assert!(matches!(rt().block_on(fetch.soc(&owner, &identifier, false)).unwrap_err(), FetchError::Invalid(_)));
    }
}

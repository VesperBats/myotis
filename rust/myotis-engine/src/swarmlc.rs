//! Light-client objects from the lc1 dataset on Swarm (`docs/ideas/swarm-client-part4.md`)
//! and, for the newest head's optimistic updates, from the head dataset
//! (`docs/ideas/swarm-client-part5.md`): the engine's [`LcSource`], asked by the sync loop.
//!
//! **Nothing is verified here beyond where the bytes came from.** A record is a
//! single-owner chunk of the dataset's owner (the catalog names it), its object the
//! bytes that record names, by address and length. Whether the object is a valid
//! light-client update is the sync loop's to decide, with its own processor and the
//! committee it holds: the dataset's publisher is a transport, as a peer is.
//!
//! A read ends at its deadline; a record that is not there, a node that is not ready and
//! a catalog without the dataset are `None` at once, and the loop asks the peers.

use crate::swarmfetch::RawChunks;
use crate::swarmstate::SwarmState;
use myotis_net::lcsource::{Answer, LcSource};
use myotis_swarm_reader::lc1::record::{identifier, object_max, Kind, Object, Record};
use std::time::Duration;
use tokio::time::Instant;

/// What reading one update may take: a record, then a file of about 27 KB (eight
/// chunks). The sync loop waits no longer for a whole span of them.
const UPDATE: Duration = Duration::from_secs(8);
/// The same for a finality update, which is in its record.
const FINALITY: Duration = Duration::from_secs(3);

/// The same for an optimistic update, of which the next slot brings the next.
const OPTIMISTIC: Duration = Duration::from_secs(2);

/// Epochs in a sync-committee period, by which the catalog's entry is found.
const EPOCHS_PER_PERIOD: u64 = 256;

/// The reader: the engine's catalogs and its node, through the state reader that holds
/// them.
pub struct SwarmLc<S: RawChunks>(pub(crate) SwarmState<S>);

impl<S: RawChunks> SwarmLc<S> {
    /// The object of the record `kind`:`key`, which belongs to sync-committee period
    /// `period` (not looked at for an optimistic update, which the head dataset holds
    /// whatever the period), read by `budget` from now.
    /// `may_miss`: the node is told that the record may not exist, so that it gives up
    /// on one sooner.
    async fn object(&self, kind: Kind, key: u64, period: u64, budget: Duration, may_miss: bool) -> Option<Vec<u8>> {
        let owner = match kind {
            // The newest head's records are the head dataset's.
            Kind::Optimistic => self.0.optimistic_owner()?,
            _ => self.0.lc_owner(period, kind as u8)?,
        };
        let fetch = self.0.fetcher();
        // A node in its first seconds misses records that exist: not asked.
        if fetch.peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS) {
            return None;
        }
        let deadline = Instant::now() + budget;
        let id = identifier(self.0.chain(), kind, key);
        let payload = fetch.soc_until(&owner, &id, may_miss, deadline).await?;
        let record = Record::decode_expected(&payload, kind, key).ok()?;
        match record.object {
            Object::Inline(object) => Some(object),
            Object::File { reference, length } => {
                let length = usize::try_from(length).ok().filter(|l| *l <= object_max(kind))?;
                let object = fetch.file(&reference, length as u64, deadline).await.ok()?;
                (object.len() == length).then_some(object)
            }
        }
    }
}

impl<S: RawChunks> LcSource for SwarmLc<S> {
    fn on(&self) -> bool {
        crate::swarmsettings::get().light_client
    }

    /// A node that runs and has found peers.
    fn ready(&self) -> bool {
        !self.0.fetcher().peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS)
    }

    fn update(&self, period: u64) -> Answer {
        let this = SwarmLc(self.0.clone());
        Box::pin(async move { this.object(Kind::Update, period, period, UPDATE, true).await })
    }

    fn finality(&self, epoch: u64) -> Answer {
        let this = SwarmLc(self.0.clone());
        Box::pin(async move { this.object(Kind::Finality, epoch, epoch / EPOCHS_PER_PERIOD, FINALITY, true).await })
    }

    fn optimistic(&self, slot: u64) -> Answer {
        let this = SwarmLc(self.0.clone());
        Box::pin(async move { this.object(Kind::Optimistic, slot, 0, OPTIMISTIC, true).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, Store};
    use crate::swarmfetch::Fetcher;
    use crate::swarmstate::Slots;
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::catalog::{Catalogs, Source};
    use std::sync::Arc;

    const NOW: u64 = Slots::MAINNET.genesis_time + 12_000;

    fn record(kind: Kind, key: u64, object: &[u8], store: &Store) -> Vec<u8> {
        let mut chunks = store.chunks.lock().unwrap();
        let rec = Record::build(kind, key, [6, 0, 0, 0], object, &mut |address, span, payload| {
            chunks.insert(address.0, myotis_swarm_reader::file::chunk_wire(span, payload));
            Ok(())
        })
        .unwrap();
        rec.encode().unwrap()
    }

    /// A reader over `store`, whose catalog names `key`'s owner for lc1 from period 1053
    /// with these kinds.
    fn reader(store: &Arc<Store>, key: &NodeKey, kinds: &str) -> SwarmLc<Store> {
        let owner = store.add_soc(key, &Default::default(), b"x");
        let catalog = format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "lc1", "chain": 1, "owner": "{owner:#x}", "status": "live", "firstPeriod": 1053,
                  "kinds": [{kinds}], "paidUntil": "2027-02-07", "batches": []}}]}}}}"#
        );
        let source = Source::parse(&catalog).expect("the test's catalog");
        SwarmLc(SwarmState::with_clock(Fetcher::new(Arc::clone(store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)))
    }

    #[test]
    fn updates_and_finality_are_read_inline_and_from_files_and_nothing_else_is() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[12; 32]).unwrap());
        let lc = reader(&store, &key, "16, 17, 19, 20");
        let long: Vec<u8> = (0..27_000u32).map(|i| (i % 251) as u8).collect();
        let short = vec![5u8; 2_100];
        store.add_soc(&key, &identifier(1, Kind::Update, 1975), &record(Kind::Update, 1975, &long, &store));
        store.add_soc(&key, &identifier(1, Kind::Finality, 505_500), &record(Kind::Finality, 505_500, &short, &store));
        // A record under another identifier than it names, and one that names a file
        // of another length than the file has.
        store.add_soc(&key, &identifier(1, Kind::Update, 1976), &record(Kind::Update, 1975, &long, &store));
        let mut lying = Record::decode(&record(Kind::Update, 1977, &long, &store)).unwrap();
        if let Object::File { length, .. } = &mut lying.object {
            *length -= 1;
        }
        store.add_soc(&key, &identifier(1, Kind::Update, 1977), &lying.encode().unwrap());
        rt().block_on(async {
            assert_eq!(lc.update(1975).await, Some(long.clone()));
            assert_eq!(lc.finality(505_500).await, Some(short.clone()));
            assert_eq!(lc.update(1974).await, None, "a period the dataset has no record of");
            assert_eq!(lc.update(1976).await, None, "a record of another period");
            assert_eq!(lc.update(1977).await, None, "a file of another length than its record says");
            assert_eq!(lc.update(1052).await, None, "a period before the dataset's first");
            assert_eq!(lc.finality(505_501).await, None);
        });
        // A catalog whose entry has no finality records: not asked for one.
        let bare = reader(&store, &key, "16");
        rt().block_on(async {
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(bare.finality(505_500).await, None);
            assert_eq!(store.asked.lock().unwrap().len(), asked);
            assert_eq!(bare.update(1975).await, Some(long.clone()));
        });
    }

    #[test]
    fn an_optimistic_update_is_read_from_the_head_dataset() {
        let (store, key, other) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[14; 32]).unwrap(), NodeKey::from_secret_bytes(&[15; 32]).unwrap());
        let (lc_owner, head_owner) = (store.add_soc(&key, &Default::default(), b"x"), store.add_soc(&other, &Default::default(), b"x"));
        let catalog = |head_kinds: &str| {
            let text = format!(
                r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                    {{"dataset": "lc1", "chain": 1, "owner": "{lc_owner:#x}", "status": "live", "firstPeriod": 1053,
                      "kinds": [16, 17, 18], "paidUntil": "2027-02-07", "batches": []}},
                    {{"dataset": "head", "chain": 1, "owner": "{head_owner:#x}", "status": "live", "kinds": [{head_kinds}], "rolling": true}}]}}}}"#
            );
            let source = Source::parse(&text).expect("the test's catalog");
            SwarmLc(SwarmState::with_clock(Fetcher::new(Arc::clone(&store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)))
        };
        let update = vec![9u8; 900];
        let slot = 16_000_000;
        store.add_soc(&other, &identifier(1, Kind::Optimistic, slot), &record(Kind::Optimistic, slot, &update, &store));
        // The same identifier under the lc1 owner, and a record of another slot.
        store.add_soc(&key, &identifier(1, Kind::Optimistic, slot + 1), &record(Kind::Optimistic, slot + 1, &update, &store));
        store.add_soc(&other, &identifier(1, Kind::Optimistic, slot + 2), &record(Kind::Optimistic, slot, &update, &store));
        let lc = catalog("18, 27, 29");
        rt().block_on(async {
            assert_eq!(lc.optimistic(slot).await, Some(update.clone()));
            assert_eq!(lc.optimistic(slot + 1).await, None, "the head dataset's owner has none, whoever else has");
            assert_eq!(lc.optimistic(slot + 2).await, None, "a record of another slot");
            // A head dataset without optimistic records: not asked.
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(catalog("27, 29").optimistic(slot).await, None);
            assert_eq!(store.asked.lock().unwrap().len(), asked);
        });
    }

    /// Objects of Gloas's sizes, from records of mainnet's first Gloas period: handed over
    /// whole, and the sync loop tells their shape by the size. (Whether one verifies is the
    /// loop's: `myotis-consensus/tests/gloas_boundary.rs`.)
    #[test]
    fn gloas_objects_are_read_and_take_the_gloas_shape() {
        use myotis_consensus::types::{LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate};
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[16; 32]).unwrap());
        let owner = store.add_soc(&key, &Default::default(), b"x");
        let catalog = format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "lc1", "chain": 1, "owner": "{owner:#x}", "status": "live", "firstPeriod": 1053,
                  "kinds": [16, 17], "paidUntil": "2027-02-07", "batches": []}},
                {{"dataset": "head", "chain": 1, "owner": "{owner:#x}", "status": "live", "kinds": [18], "rolling": true}}]}}}}"#
        );
        let source = Source::parse(&catalog).expect("the test's catalog");
        let lc = SwarmLc(SwarmState::with_clock(Fetcher::new(Arc::clone(&store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)));
        let config = myotis_net::ChainConfig::mainnet();
        let (period, epoch, slot) = (1_975, 505_600, 505_600 * 32);
        let put = |kind: Kind, key_: u64, len: usize| {
            store.add_soc(&key, &identifier(1, kind, key_), &record(kind, key_, &vec![0; len], &store));
        };
        put(Kind::Update, period, LightClientUpdate::GLOAS_SIZE);
        put(Kind::Finality, epoch, LightClientFinalityUpdate::GLOAS_SIZE);
        put(Kind::Optimistic, slot, LightClientOptimisticUpdate::GLOAS_SIZE);
        rt().block_on(async {
            let update = lc.update(period).await.expect("the update");
            let fork = config.lc_fork_of_chunk(&[], update.len(), LightClientUpdate::GLOAS_SIZE);
            assert_eq!(fork, myotis_consensus::fork::LcFork::Gloas);
            LightClientUpdate::decode_for(fork, &update).expect("the update decodes");
            let finality = lc.finality(epoch).await.expect("the finality update");
            let fork = config.lc_fork_of_chunk(&[], finality.len(), LightClientFinalityUpdate::GLOAS_SIZE);
            LightClientFinalityUpdate::decode_for(fork, &finality).expect("the finality update decodes");
            let optimistic = lc.optimistic(slot).await.expect("the optimistic update");
            let fork = config.lc_fork_of_chunk(&[], optimistic.len(), LightClientOptimisticUpdate::GLOAS_SIZE);
            LightClientOptimisticUpdate::decode_for(fork, &optimistic).expect("the optimistic update decodes");
        });
    }

    /// Live, on Swarm mainnet: the update of the last whole sync-committee period and a
    /// finality update of the last epochs, read through the shipped catalog and decoded
    /// as the sync loop decodes them. Prints how long the reads take.
    #[test]
    #[ignore]
    fn updates_and_finality_live() {
        use myotis_consensus::types::{LightClientFinalityUpdate, LightClientUpdate};
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let lc = SwarmLc(SwarmState::new(fetch.clone(), Slots::MAINNET, Catalogs::new(Source::default(), [])));
        let config = myotis_net::ChainConfig::mainnet();
        let slot = config.current_slot_estimate();
        let (period, epoch) = (slot / 8192, slot / 32);
        rt().block_on(async {
            assert!(crate::swarmcatalog::ready(&fetch, Instant::now() + Duration::from_secs(60)).await);
            for p in [period - 1, period - 2] {
                let (started, mut tries, mut got) = (std::time::Instant::now(), 0, None);
                // A node in its first seconds is not asked at all: until it has peers.
                while got.is_none() && tries < 30 {
                    tries += 1;
                    got = lc.update(p).await;
                    if got.is_none() {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                println!("update:{p}: {:?} bytes after {tries} tries, {:?}", got.as_ref().map(Vec::len), started.elapsed());
                if let Some(ssz) = got {
                    let fork = config.lc_fork_of_chunk(&[], ssz.len(), LightClientUpdate::GLOAS_SIZE);
                    let update = LightClientUpdate::decode_for(fork, &ssz).expect("the update decodes");
                    assert_eq!(update.attested_header.beacon.slot / 8192, p);
                } else if p == period - 2 {
                    panic!("no update of period {p}");
                }
            }
            // A span as the sync loop reads it: eight periods, three at a time.
            let span: Vec<u64> = (period - 9..period - 1).collect();
            let (started, mut got) = (std::time::Instant::now(), 0);
            for window in span.chunks(3) {
                let mut reads = tokio::task::JoinSet::new();
                for p in window {
                    reads.spawn(lc.update(*p));
                }
                while let Some(read) = reads.join_next().await {
                    got += usize::from(matches!(read, Ok(Some(_))));
                }
            }
            println!("a span of {} periods, three at a time: {got} read in {:?}", span.len(), started.elapsed());
            // The optimistic records of the last slots, decoded as the sync loop decodes them.
            let mut newest = None;
            for s in (slot - 6..=slot).rev() {
                let started = std::time::Instant::now();
                let got = lc.optimistic(s).await;
                println!("optimistic:{s}: {:?} bytes, {:?}", got.as_ref().map(Vec::len), started.elapsed());
                if let Some(ssz) = got {
                    use myotis_consensus::types::LightClientOptimisticUpdate;
                    let fork = config.lc_fork_of_chunk(&[], ssz.len(), LightClientOptimisticUpdate::GLOAS_SIZE);
                    let update = LightClientOptimisticUpdate::decode_for(fork, &ssz).expect("the optimistic update decodes");
                    assert_eq!(update.signature_slot, s);
                    newest = newest.or(Some(update.attested_header.beacon.slot));
                }
            }
            println!("newest attested slot from the head dataset: {newest:?}, clock slot {slot}");
            assert!(newest.is_some(), "no optimistic record of the last seven slots");
            let mut any = false;
            for e in (epoch - 14..epoch).rev() {
                let started = std::time::Instant::now();
                let got = lc.finality(e).await;
                println!("finality:{e}: {:?} bytes, {:?}", got.as_ref().map(Vec::len), started.elapsed());
                if let Some(ssz) = got {
                    let fork = config.lc_fork_of_chunk(&[], ssz.len(), LightClientFinalityUpdate::GLOAS_SIZE);
                    let update = LightClientFinalityUpdate::decode_for(fork, &ssz).expect("the finality update decodes");
                    println!("  attested slot {} (epoch {}), finalized slot {}", update.attested_header.beacon.slot, update.attested_header.beacon.slot / 32, update.finalized_header.beacon.slot);
                    assert!(update.attested_header.beacon.slot / 32 >= e);
                    any = true;
                }
            }
            assert!(any, "no finality update of the last fourteen epochs");
        });
    }
}

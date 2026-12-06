//! Record golden vectors of the EEZ RollupX network 696991 over devp2p: for
//! each block, its raw header, its transactions as served, and its receipts as
//! receipts-trie values. Part 3 of `feature/gnosis-eez` (#951); dev-only, like
//! `el::eez` (docs/ideas/gnosis-eez.md §4).
//!
//! It dials the profile's pinned peers (`el::eez::rollupx`) with the
//! production session, and checks before writing anything:
//!
//! - keccak of the raw header is the hash the block was asked for or linked by;
//! - `transactionsRoot` over the transactions as served;
//! - `receiptsRoot` over the receipts, once [`BlockReceipts::canonical`] has
//!   turned the peer's eth/69+ shape back into trie values.
//!
//! A block whose roots do not verify is still written, with the failure as a
//! `# FAILED` comment and no `verified` line, so the gap is on record: the
//! test (`el::eez::rollupx` vectors) holds every block either to verified or
//! to its recorded failure, and part 4 (EEZ transaction types) closes those.
//!
//! The blocks are asked for by NUMBER, so nothing here says they are
//! canonical: that is the registry anchor's job (part 5). The vectors pin
//! decoding and root rebuilding only.
//!
//! ```bash
//! cargo run --release -p myotis-net --example record_eez_vectors
//! # → rust/testdata/el/eez/rollupx-696991-blocks.txt
//! ```
//!
//! Options: `--out <path>`; `--blocks n,n,…` (default: the committed set,
//! chosen for its transaction types: two `0x45`, a `0x2`, a `0x46`, an empty
//! block).

use std::fmt::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use myotis_core::header::BlockHeader;
use myotis_core::keccak::keccak256;
use myotis_core::triehash;
use myotis_net::el::eez::rollupx;
use myotis_net::el::eth::session::{EthConfig, EthSession};
use myotis_net::el::peer::ManagedPeer;
use myotis_net::el::rlpx::transport::RlpxConnection;

#[path = "probe_common/mod.rs"]
mod probe_common;
use probe_common::fresh_node_key;

/// The committed set: block → why it is in it (RPC census, 2026-12-06).
const DEFAULT_BLOCKS: [(u64, &str); 5] = [
    (1_201_932, "0x45 native transaction"),
    (1_645_416, "0x45 native transaction"),
    (1_672_394, "0x2 EIP-1559 transaction"),
    (1_672_395, "0x46 L1 history update"),
    (1_672_396, "empty block"),
];

const DEFAULT_OUT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/el/eez/rollupx-696991-blocks.txt"
);

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut out = DEFAULT_OUT.to_string();
    let mut blocks: Vec<(u64, String)> =
        DEFAULT_BLOCKS.iter().map(|(n, why)| (*n, (*why).to_string())).collect();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--out", Some(v)) => out = v,
            ("--blocks", Some(v)) => {
                let mut list = Vec::new();
                for n in v.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                    match n.parse::<u64>() {
                        Ok(n) => list.push((n, "requested".to_string())),
                        Err(e) => {
                            eprintln!("--blocks {n}: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                blocks = list;
            }
            (other, _) => {
                eprintln!("unknown or incomplete option {other}; see the module docs");
                return ExitCode::FAILURE;
            }
        }
    }

    let key = fresh_node_key();
    let cfg = rollupx::el_config();
    let eth = EthConfig {
        network_id: cfg.network_id,
        genesis_hash: cfg.genesis_hash,
        fork_id_hash: cfg.fork_id_hash,
        fork_next: cfg.fork_next,
        head_hash: cfg.genesis_hash,
        head_number: 0,
        listen_port: 0,
        genesis_header_rlp: None,
    };

    let mut last_err = String::from("no pinned peer");
    for (addr, pubkey) in &cfg.boot_enodes {
        println!("dialling {addr}");
        let session = async {
            let conn = RlpxConnection::dial(Arc::clone(&key), *addr, *pubkey)
                .await
                .map_err(|e| format!("dial: {e}"))?;
            EthSession::handshake(conn, &key.public_key_bytes(), &eth, None).await
        };
        let session = match tokio::time::timeout(Duration::from_secs(20), session).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                println!("  {e}");
                last_err = e;
                continue;
            }
            Err(_) => {
                println!("  handshake timed out");
                last_err = "handshake timed out".into();
                continue;
            }
        };
        println!(
            "  {} eth/{} snap/{:?}",
            session.peer_hello.client_id, session.eth_version, session.snap_version
        );
        let peer = ManagedPeer::spawn(session, *addr);
        match record(&peer, &blocks).await {
            Ok(text) => {
                peer.close().await;
                if let Err(e) = std::fs::write(&out, text) {
                    eprintln!("write {out}: {e}");
                    return ExitCode::FAILURE;
                }
                println!("wrote {out}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                println!("  recording failed: {e}");
                last_err = e;
                peer.close().await;
            }
        }
    }
    eprintln!("no pinned peer recorded the vectors: {last_err}");
    ExitCode::FAILURE
}

/// Fetch and check every block, then render the vector file.
async fn record(peer: &ManagedPeer, blocks: &[(u64, String)]) -> Result<String, String> {
    let mut text = String::new();
    text.push_str(
        "# EEZ RollupX 696991 golden vectors: raw header, transactions as served, receipts as\n\
         # receipts-trie values. Recorded over devp2p by examples/record_eez_vectors.rs; every\n\
         # value is re-checked by the test (header keccak, transactionsRoot, receiptsRoot).\n\
         # See README.md in this directory.\n",
    );
    let mut failed = 0usize;
    for (number, why) in blocks {
        let headers = peer.get_block_headers_by_number_raw(*number, 1).await?;
        let Some(h) = headers.into_iter().find(|h| h.header.number == *number) else {
            return Err(format!("block {number}: the peer served no header"));
        };
        if keccak256(&h.raw_rlp) != h.hash {
            return Err(format!("block {number}: header keccak is not its hash"));
        }
        let header = BlockHeader::decode(&h.raw_rlp).map_err(|e| format!("block {number}: {}", e.0))?;

        let bodies = peer.get_block_bodies(&[h.hash]).await?;
        let Some(body) = bodies.into_iter().next() else {
            return Err(format!("block {number}: the peer served no body"));
        };
        let txs: Vec<&[u8]> = body.transactions.iter().collect();

        let receipts = peer.get_receipts(&[h.hash]).await?;
        let Some(receipts) = receipts.into_iter().next() else {
            return Err(format!("block {number}: the peer served no receipts"));
        };

        let _ = writeln!(text, "\nblock={number}");
        let _ = writeln!(text, "# {why}");
        let _ = writeln!(text, "hash={}", hex(&h.hash));
        let _ = writeln!(text, "header_rlp={}", hex(&h.raw_rlp));
        for tx in &txs {
            let _ = writeln!(text, "tx={}", hex(tx));
        }

        let mut problems = Vec::new();
        if !triehash::verify(txs.iter().copied(), &header.transactions_root) {
            problems.push("transactionsRoot does not match the transactions".to_string());
        }
        match receipts.canonical(txs.len()) {
            Ok(values) => {
                for r in values.iter() {
                    let _ = writeln!(text, "receipt={}", hex(r));
                }
                if !triehash::verify(values.iter(), &header.receipts_root) {
                    problems.push("receiptsRoot does not match the receipts".to_string());
                }
            }
            Err(e) => problems.push(format!("receipts not canonicalized: {}", e.0)),
        }
        if problems.is_empty() {
            let _ = writeln!(text, "verified=transactionsRoot,receiptsRoot");
            println!("  block {number} ({why}): {} tx, roots verified", txs.len());
        } else {
            failed += 1;
            for p in &problems {
                let _ = writeln!(text, "# FAILED {p}");
            }
            println!("  block {number} ({why}): {} tx, FAILED: {}", txs.len(), problems.join("; "));
        }
    }
    if failed > 0 {
        println!("{failed} block(s) recorded with their failure (part 4 closes those)");
    }
    Ok(text)
}

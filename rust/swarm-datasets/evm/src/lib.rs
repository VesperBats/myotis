//! The browser's EVM (eth2swarm's docs/wasm-evm.md): Myotis's `myotis-evm` runs `eth_call` over state
//! the page has already proved from state1, as a wasm module of its own, loaded only when a
//! page runs a call.
//!
//! A browser cannot block on a fetch, and `myotis-evm` reads state through a synchronous
//! [`SnapStateOracle`]. So the module runs a call over the state it holds and, when the
//! call needs state it does not hold, answers with what is missing: the accounts, the
//! storage slots and the code. The page reads them (`State1.account()`, `.storage()`,
//! `.code()`, each proved against the block's state root or code hash), hands them in, and
//! runs the call again. `myotis-evm`'s own convergence loop finds what a call reads in
//! passes that hand out placeholders for missing state; its prefetch waves, which on a
//! node fetch in parallel, here only note what each pass found. The world is also the
//! executor's caches, so those passes run on everything handed in so far. One round trip
//! of the page then brings a whole hop of the call's data dependencies (a proxy's
//! implementation slot; then that contract, with its code; then its slots), not one read
//! at a time.
//!
//! **What the module trusts.** It verifies nothing itself: every account, slot and code it
//! is handed is taken as proved at the context's state root. The page hands in only what
//! the verifier module (`wasm`) proved, so the trust boundary is the page's
//! JavaScript, which decides what to show anyway. The module checks what it can on its own:
//! state is handed in with the root it was proved at, refused for a world at another
//! ([`World::put_all`]); code is taken only for a hash an account handed in has; and no
//! answer comes from a run in which a read was refused (`Session::call`).
//!
//! The calling convention is `wasm`'s, with the same names (`e2s_alloc`,
//! `e2s_free`, `e2s_out_ptr`, `e2s_out_len`), so `js/e2s.mjs`'s wrapper drives both
//! modules: inputs in memory the caller took with [`e2s_alloc`], a status per call, the
//! result or a message in the output buffer, a world as a handle until [`evm_drop`]. The
//! module imports nothing and does no I/O.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use alloy_primitives::Bytes;
use anyhow::{Context, Result, anyhow, bail, ensure};
use myotis_evm::cache::{BytecodeCache, StateProofCache};
use myotis_evm::{
    BlockContext, EvmError, EvmExecutor, OracleAccount, OracleError, SnapStateOracle, U256,
};
use serde_json::{Value, json};

pub mod ens;

/// The call succeeded; the output buffer holds its result.
pub const OK: i32 = 0;
/// The call failed; the output buffer holds the reason.
pub const ERR: i32 = 1;

/// keccak256 of no bytes: the code hash of an account without code.
const EMPTY_CODE: [u8; 32] = myotis_core::trie::EMPTY_CODE_HASH;
/// The root of an empty trie: the storage root of an account without storage.
const EMPTY_ROOT: [u8; 32] = myotis_core::trie::EMPTY_TRIE_ROOT;

/// The most items one round may ask for: a call held back by a refused read that names
/// more at once (with what its discovery passes noted) fails. A call's reads are bounded by
/// its gas (about 14,000 slots in 30 M); a view call a page runs reads far fewer.
pub const MAX_NEEDS: usize = 4_096;

// -------------------------------------------------------------------------------------
// The world: state handed in, and what a call found missing.

/// What a call needs that the world does not hold.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Needs {
    pub accounts: BTreeSet<[u8; 20]>,
    pub slots: BTreeSet<([u8; 20], [u8; 32])>,
    /// Code by hash: the page reads it through an account that has the hash.
    pub code: BTreeSet<[u8; 32]>,
}

impl Needs {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.slots.is_empty() && self.code.is_empty()
    }

    fn len(&self) -> usize {
        self.accounts.len() + self.slots.len() + self.code.len()
    }
}

#[derive(Default)]
struct State {
    /// `None`: proved absent.
    accounts: HashMap<[u8; 20], Option<OracleAccount>>,
    storage: HashMap<([u8; 20], [u8; 32]), U256>,
    code: HashMap<[u8; 32], Vec<u8>>,
    needs: Needs,
    /// Whether a read was refused since the last [`World::take`]: the executor went on
    /// without state it asked for. A discovery wave's notes alone do not set it.
    refused: bool,
}

impl State {
    /// The value of a slot if the world can answer it: the account is absent or has no
    /// storage (zero, no read), or the slot was handed in.
    fn slot(&self, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        match self.accounts.get(address) {
            Some(None) => Some(U256::ZERO),
            Some(Some(a)) if a.storage_root == EMPTY_ROOT => Some(U256::ZERO),
            _ => self.storage.get(&(*address, *slot)).copied(),
        }
    }

    fn need_slot(&mut self, address: [u8; 20], slot: [u8; 32]) {
        if !self.accounts.contains_key(&address) {
            self.needs.accounts.insert(address);
        }
        self.needs.slots.insert((address, slot));
    }
}

/// The state of one block a page has proved, behind `myotis-evm`'s oracle: what it holds
/// is answered, what it does not is noted in [`Needs`] and refused as unavailable.
pub struct World {
    root: [u8; 32],
    state: Mutex<State>,
}

impl World {
    pub fn new(root: [u8; 32]) -> Self {
        Self {
            root,
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic aborts the module (`panic = "abort"`), so no lock is ever poisoned in it;
        // natively a poisoned lock is still the world's state.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check_root(
        &self,
        root: &[u8; 32],
        address: [u8; 20],
        slot: Option<[u8; 32]>,
    ) -> Result<(), OracleError> {
        if *root == self.root {
            Ok(())
        } else {
            // A refused read like any other: no answer from a run that saw one, whatever the
            // executor made of it (issue 177). Nothing is noted: another root's state is
            // never asked for.
            self.state().refused = true;
            Err(OracleError::StateUnavailable {
                state_root: *root,
                address,
                slot,
            })
        }
    }

    /// Hands in proved state at `root`, which must be this world's state root: accounts
    /// (`None`: absent), slots of accounts, code. Code is taken only for a code hash an
    /// account holds (in the world, or among `items`), which ties it to that hash; accounts
    /// and slots are taken as proved at `root`. A value handed in again must be the same
    /// (the state of one block does not change). All of `items` or none: a refused one
    /// leaves the world as it was.
    pub fn put_all(&self, root: &[u8; 32], items: Vec<Item>) -> Result<()> {
        ensure!(
            *root == self.root,
            "state proved at root 0x{}, handed to a world at 0x{}",
            hex(root),
            hex(&self.root)
        );
        let mut s = self.state();
        let mut accounts: HashMap<[u8; 20], Option<OracleAccount>> = HashMap::new();
        let mut storage: HashMap<([u8; 20], [u8; 32]), U256> = HashMap::new();
        let mut code: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for item in items {
            match item {
                Item::Account(address, account) => {
                    if let Some(had) = s.accounts.get(&address).or(accounts.get(&address)) {
                        ensure!(
                            *had == account,
                            "account 0x{} handed in twice, differently",
                            hex(&address)
                        );
                    }
                    accounts.insert(address, account);
                }
                Item::Slot(address, slot, value) => {
                    if let Some(had) = s
                        .storage
                        .get(&(address, slot))
                        .or(storage.get(&(address, slot)))
                    {
                        ensure!(
                            *had == value,
                            "slot 0x{} of 0x{} handed in twice, differently",
                            hex(&slot),
                            hex(&address)
                        );
                    }
                    storage.insert((address, slot), value);
                }
                Item::Code(c) => code.push((myotis_core::keccak::keccak256(&c), c)),
            }
        }
        for (hash, _) in &code {
            // Only code an account holds: anything else is a reader's mistake, named here
            // rather than left to run the call out of rounds.
            ensure!(
                s.accounts
                    .values()
                    .chain(accounts.values())
                    .flatten()
                    .any(|a| a.code_hash == *hash),
                "code with hash 0x{} that no account handed in has",
                hex(hash)
            );
        }
        s.accounts.extend(accounts);
        s.storage.extend(storage);
        s.code.extend(code);
        Ok(())
    }

    /// [`World::put_all`] of one item, at this world's root.
    pub fn put(&self, item: Item) -> Result<()> {
        self.put_all(&self.root.clone(), vec![item])
    }

    /// What the last call found missing, forgotten here.
    pub fn take_needs(&self) -> Needs {
        self.take().0
    }

    /// What the last call found missing, and whether a read was refused (not only noted by a
    /// discovery wave; a read at another root is refused and notes nothing); both forgotten
    /// here.
    pub fn take(&self) -> (Needs, bool) {
        let mut s = self.state();
        (std::mem::take(&mut s.needs), std::mem::take(&mut s.refused))
    }

    /// The accounts the world holds whose code hash is `hash`: where a page reads that code.
    pub fn with_code(&self, hash: &[u8; 32]) -> Vec<[u8; 20]> {
        let s = self.state();
        let mut out: Vec<[u8; 20]> = s
            .accounts
            .iter()
            .filter(|(_, a)| a.as_ref().is_some_and(|a| a.code_hash == *hash))
            .map(|(address, _)| *address)
            .collect();
        out.sort();
        out
    }
}

/// The world is also the executor's caches: its discovery passes read only the caches, so
/// they see every account, slot and code handed in, and the wave that follows names only
/// what is still missing. What the executor would put there came from the world: nothing
/// is kept twice.
impl StateProofCache for World {
    fn get_account(&self, root: &[u8; 32], address: &[u8; 20]) -> Option<Option<OracleAccount>> {
        (*root == self.root)
            .then(|| self.state().accounts.get(address).cloned())
            .flatten()
    }
    fn put_account(&self, _: &[u8; 32], _: &[u8; 20], _: Option<OracleAccount>) {}
    fn get_storage(&self, root: &[u8; 32], address: &[u8; 20], slot: &U256) -> Option<U256> {
        (*root == self.root)
            .then(|| self.state().slot(address, &slot.to_be_bytes::<32>()))
            .flatten()
    }
    fn put_storage(&self, _: &[u8; 32], _: &[u8; 20], _: &U256, _: U256) {}
}

impl BytecodeCache for World {
    fn get(&self, code_hash: &[u8; 32]) -> Option<Bytes> {
        if *code_hash == EMPTY_CODE {
            return Some(Bytes::new());
        }
        self.state()
            .code
            .get(code_hash)
            .map(|c| Bytes::copy_from_slice(c))
    }
    fn put(&self, _: &[u8; 32], _: Bytes) {}
}

/// One piece of proved state handed to [`World::put`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Account([u8; 20], Option<OracleAccount>),
    Slot([u8; 20], [u8; 32], U256),
    Code(Vec<u8>),
}

impl SnapStateOracle for World {
    fn fetch_account(
        &self,
        state_root: &[u8; 32],
        address: [u8; 20],
    ) -> Result<Option<OracleAccount>, OracleError> {
        self.check_root(state_root, address, None)?;
        let mut s = self.state();
        match s.accounts.get(&address) {
            Some(a) => Ok(a.clone()),
            None => {
                s.needs.accounts.insert(address);
                s.refused = true;
                Err(OracleError::StateUnavailable {
                    state_root: *state_root,
                    address,
                    slot: None,
                })
            }
        }
    }

    fn fetch_storage(
        &self,
        state_root: &[u8; 32],
        address: [u8; 20],
        slot: U256,
    ) -> Result<U256, OracleError> {
        let slot = slot.to_be_bytes::<32>();
        self.check_root(state_root, address, Some(slot))?;
        let mut s = self.state();
        match s.slot(&address, &slot) {
            Some(v) => Ok(v),
            None => {
                s.need_slot(address, slot);
                s.refused = true;
                Err(OracleError::StateUnavailable {
                    state_root: *state_root,
                    address,
                    slot: Some(slot),
                })
            }
        }
    }

    fn fetch_bytecode(&self, code_hash: &[u8; 32]) -> Result<Vec<u8>, OracleError> {
        if *code_hash == EMPTY_CODE {
            return Ok(Vec::new());
        }
        let mut s = self.state();
        match s.code.get(code_hash) {
            Some(c) => Ok(c.clone()),
            None => {
                s.needs.code.insert(*code_hash);
                s.refused = true;
                Err(OracleError::BytecodeUnavailable {
                    code_hash: *code_hash,
                })
            }
        }
    }

    /// A wave fetches nothing here: it notes what the pass found missing, for the page.
    fn prefetch_batch(
        &self,
        state_root: &[u8; 32],
        accounts: &[([u8; 20], Vec<U256>)],
        code_hashes: &[[u8; 32]],
        _proof_sink: &dyn StateProofCache,
        _code_sink: &dyn BytecodeCache,
    ) {
        if *state_root != self.root {
            return;
        }
        let mut s = self.state();
        for (address, slots) in accounts {
            if !s.accounts.contains_key(address) {
                s.needs.accounts.insert(*address);
            }
            for slot in slots {
                let slot = slot.to_be_bytes::<32>();
                if s.slot(address, &slot).is_none() {
                    s.need_slot(*address, slot);
                }
            }
        }
        for hash in code_hashes {
            if *hash != EMPTY_CODE && !s.code.contains_key(hash) {
                s.needs.code.insert(*hash);
            }
        }
    }
}

// -------------------------------------------------------------------------------------
// A call, run to an answer or to what it needs.

/// What a call came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It returned this data.
    Done(Vec<u8>),
    /// It reverted with this data: an answer too, over verified state.
    Reverted(Vec<u8>),
    /// It needs this state first: hand it in and run the call again.
    Needs(Needs),
}

/// A world and the executor over it, at one block.
pub struct Session {
    world: Arc<World>,
    executor: EvmExecutor,
    ctx: BlockContext,
}

impl Session {
    pub fn new(ctx: BlockContext) -> Self {
        let world = Arc::new(World::new(ctx.state_root));
        // The world is the oracle and both caches (see its cache impls).
        let executor = EvmExecutor::new(world.clone(), world.clone(), world.clone());
        Self {
            world,
            executor,
            ctx,
        }
    }

    pub fn world(&self) -> &World {
        &self.world
    }

    /// Runs `calldata` against `to` from `from` (zero: an anonymous caller), as `eth_call`
    /// does, over the state handed in so far.
    pub fn call(&self, from: [u8; 20], to: [u8; 20], calldata: &[u8]) -> Result<Outcome> {
        self.world.take();
        let result = self
            .executor
            .call_view_from(from, to, calldata, U256::ZERO, &self.ctx);
        let (needs, refused) = self.world.take();
        outcome(result, needs, refused)
    }
}

/// What a run came to, from its result, what it noted missing and whether a read was
/// refused. An answer only over state that was handed in, whatever the executor made of a
/// refused read: a run in which one was refused asks for what it noted, even if it ended
/// with an answer or an error, or fails when it noted nothing. What a discovery wave alone
/// noted (a pass on placeholders) does not hold back an answer the real run made over held
/// state.
fn outcome(result: Result<Vec<u8>, EvmError>, needs: Needs, refused: bool) -> Result<Outcome> {
    let blocked = match &result {
        Ok(_) | Err(EvmError::Reverted { .. }) => refused,
        Err(e) => refused || missing(e),
    };
    if blocked {
        ensure!(
            !needs.is_empty(),
            "the call misses state it did not name (or read another block's state){}",
            result.err().map_or_else(String::new, |e| format!(": {e}"))
        );
        ensure!(
            needs.len() <= MAX_NEEDS,
            "the call needs {} items at once, more than {MAX_NEEDS}",
            needs.len()
        );
        return Ok(Outcome::Needs(needs));
    }
    match result {
        Ok(out) => Ok(Outcome::Done(out)),
        Err(EvmError::Reverted { data }) => Ok(Outcome::Reverted(data)),
        Err(e) => bail!("{e}"),
    }
}

/// Whether `e` is state the world does not hold yet, which the page can hand in.
fn missing(e: &EvmError) -> bool {
    match e {
        EvmError::Oracle(
            OracleError::StateUnavailable { .. } | OracleError::BytecodeUnavailable { .. },
        ) => true,
        EvmError::CallFailed { error, .. } | EvmError::FailedWithGas { error, .. } => {
            missing(error)
        }
        _ => false,
    }
}

// -------------------------------------------------------------------------------------
// JSON in and out.

fn hex(b: &[u8]) -> String {
    alloy_primitives::hex::encode(b)
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex(b))
}

/// Hex, with or without `0x`: ASCII hex digits only (no signs, nothing else).
fn unhex(s: &str) -> Result<Vec<u8>> {
    alloy_primitives::hex::decode(s).map_err(|e| anyhow!("not hex: {e}"))
}

fn fixed<const N: usize>(v: &Value, what: &str) -> Result<[u8; N]> {
    let s = v
        .as_str()
        .with_context(|| format!("{what}: not a string"))?;
    unhex(s)?
        .try_into()
        .map_err(|b: Vec<u8>| anyhow!("{what}: {} bytes, not {N}", b.len()))
}

/// A number as `0x` hex (any size up to 256 bits) or a JSON integer.
fn uint(v: &Value, what: &str) -> Result<U256> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .map(U256::from)
            .with_context(|| format!("{what}: not a whole number")),
        Value::String(s) => {
            let h = s
                .strip_prefix("0x")
                .with_context(|| format!("{what}: not 0x hex"))?;
            U256::from_str_radix(if h.is_empty() { "0" } else { h }, 16)
                .map_err(|e| anyhow!("{what}: {e}"))
        }
        _ => bail!("{what}: not a number"),
    }
}

fn u64_of(v: &Value, what: &str) -> Result<u64> {
    u64::try_from(uint(v, what)?).map_err(|_| anyhow!("{what}: past 64 bits"))
}

/// The block context from JSON: `{stateRoot, number, parentHash, timestamp, baseFee,
/// coinbase, prevRandao, gasLimit, chainId, difficulty}`, the fields of the verified header of
/// the block, `excessBlobGas` from Cancun on (BLOBBASEFEE follows from it: a call that reads
/// the opcode in a context without it fails, it is not answered), and `slotNumber` from
/// Amsterdam on. A block before the Merge (`difficulty` not 0) is refused: [`BlockContext`]
/// has no field for it, and DIFFICULTY would answer 0.
pub fn context(v: &Value) -> Result<BlockContext> {
    let optional = |k: &str| match &v[k] {
        Value::Null => Ok(None),
        n => u64_of(n, k).map(Some),
    };
    ensure!(
        uint(&v["difficulty"], "difficulty")?.is_zero(),
        "a block before the Merge: calls are not served there"
    );
    Ok(BlockContext {
        state_root: fixed(&v["stateRoot"], "stateRoot")?,
        block_number: u64_of(&v["number"], "number")?,
        parent_hash: Some(fixed(&v["parentHash"], "parentHash")?),
        timestamp: u64_of(&v["timestamp"], "timestamp")?,
        base_fee_per_gas: u64_of(&v["baseFee"], "baseFee")?,
        coinbase: fixed(&v["coinbase"], "coinbase")?,
        prev_randao: fixed(&v["prevRandao"], "prevRandao")?,
        chain_id: u64_of(&v["chainId"], "chainId")?,
        gas_limit: u64_of(&v["gasLimit"], "gasLimit")?,
        slot_number: optional("slotNumber")?,
        excess_blob_gas: optional("excessBlobGas")?,
    })
}

/// State to hand in, from JSON: `{accounts: [{address, account}], slots: [{address, slot,
/// value}], code: ["0x…"]}`, each list optional; `account` `{nonce, balance, storageRoot,
/// codeHash}` or `null` (proved absent), never left out.
pub fn items(v: &Value) -> Result<Vec<Item>> {
    let list = |k: &str| -> Result<Vec<Value>> {
        match v.get(k) {
            None => Ok(Vec::new()),
            Some(Value::Array(l)) => Ok(l.clone()),
            Some(_) => bail!("{k}: not a list"),
        }
    };
    let mut out = Vec::new();
    for a in list("accounts")? {
        let address = fixed(&a["address"], "address")?;
        // `null` proves the account absent; a missing value proves nothing.
        let account = match a
            .get("account")
            .context("an account entry without its account")?
        {
            Value::Null => None,
            x => Some(OracleAccount {
                nonce: u64_of(&x["nonce"], "nonce")?,
                balance: uint(&x["balance"], "balance")?,
                storage_root: fixed(&x["storageRoot"], "storageRoot")?,
                code_hash: fixed(&x["codeHash"], "codeHash")?,
            }),
        };
        out.push(Item::Account(address, account));
    }
    for s in list("slots")? {
        out.push(Item::Slot(
            fixed(&s["address"], "address")?,
            fixed(&s["slot"], "slot")?,
            uint(&s["value"], "value")?,
        ));
    }
    for c in list("code")? {
        let s = c.as_str().context("code: not a string")?;
        out.push(Item::Code(unhex(s)?));
    }
    Ok(out)
}

/// An outcome as JSON: `{status: "done" | "reverted", output}`, or `{status: "needs",
/// accounts, slots: [{address, slot}], code: [{hash, from}]}`, `from` the accounts the
/// world holds with that code hash (read the code through one of them).
pub fn outcome_json(world: &World, o: &Outcome) -> Value {
    match o {
        Outcome::Done(out) => json!({ "status": "done", "output": hex0x(out) }),
        Outcome::Reverted(out) => json!({ "status": "reverted", "output": hex0x(out) }),
        Outcome::Needs(n) => json!({
            "status": "needs",
            "accounts": n.accounts.iter().map(|a| hex0x(a)).collect::<Vec<_>>(),
            "slots": n.slots.iter().map(|(a, s)| json!({ "address": hex0x(a), "slot": hex0x(s) })).collect::<Vec<_>>(),
            "code": n.code.iter().map(|h| json!({
                "hash": hex0x(h),
                "from": world.with_code(h).iter().map(|a| hex0x(a)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
    }
}

// -------------------------------------------------------------------------------------
// The exports.

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static SESSIONS: RefCell<Sessions> = RefCell::new(Sessions::default());
}

#[derive(Default)]
struct Sessions {
    next: u32,
    live: HashMap<u32, Session>,
}

fn finish(result: Result<Vec<u8>>) -> i32 {
    let (status, bytes) = match result {
        Ok(b) => (OK, b),
        Err(e) => (ERR, format!("{e:#}").into_bytes()),
    };
    OUT.with(|o| *o.borrow_mut() = bytes);
    status
}

/// # Safety
/// `ptr` must point to `len` readable bytes (memory from [`e2s_alloc`]), or be null.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller guarantees `len` readable bytes at `ptr`.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

fn json_in(b: &[u8]) -> Result<Value> {
    serde_json::from_slice(b).context("not JSON")
}

fn with_session<T>(h: u32, f: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
    SESSIONS.with(|c| {
        let c = c.borrow();
        let s = c.live.get(&h).ok_or_else(|| anyhow!("no EVM world {h}"))?;
        f(s)
    })
}

/// Takes `len` bytes of memory for an input.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Gives back memory from [`e2s_alloc`].
///
/// # Safety
/// `ptr` and `len` must be a pair [`e2s_alloc`] returned and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e2s_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        // SAFETY: allocated by `e2s_alloc` with capacity `len.max(1)`.
        drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
    }
}

/// Where the last call's output is.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

/// How long the last call's output is.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

/// A new world at the block whose context is the input, as JSON ([`context`]). Returns the
/// handle (`u32` LE).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_new(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        let ctx = context(&json_in(b)?)?;
        SESSIONS.with(|c| {
            let mut c = c.borrow_mut();
            c.next = c.next.wrapping_add(1).max(1);
            while c.live.contains_key(&c.next) {
                c.next = c.next.wrapping_add(1).max(1);
            }
            let h = c.next;
            c.live.insert(h, Session::new(ctx));
            Ok(h.to_le_bytes().to_vec())
        })
    })())
}

/// Hands world `h` proved state, the input as JSON ([`items`]) with `stateRoot`, the root
/// it was proved at, which must be the world's ([`World::put_all`]). All of it or nothing.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_put(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        let v = json_in(b)?;
        let root = fixed(&v["stateRoot"], "stateRoot")?;
        let items = items(&v)?;
        with_session(h, |s| {
            s.world().put_all(&root, items)?;
            Ok(Vec::new())
        })
    })())
}

/// Runs a call in world `h`: the input is `from (20 bytes) ‖ to (20 bytes) ‖ calldata`.
/// Returns its outcome as JSON ([`outcome_json`]).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_call(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        ensure!(b.len() >= 40, "a call is from ‖ to ‖ calldata");
        let (from, rest) = b.split_at(20);
        let (to, calldata) = rest.split_at(20);
        with_session(h, |s| {
            let o = s.call(from.try_into()?, to.try_into()?, calldata)?;
            Ok(serde_json::to_vec(&outcome_json(s.world(), &o))?)
        })
    })())
}

/// Looks up the address record of an ENS name in world `h` ([`ens::run`]): the input is
/// the name, normalized (ENSIP-15), as UTF-8. Returns the outcome as JSON
/// ([`ens::outcome_json`]).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_ens_address(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        let name = std::str::from_utf8(b).context("a name that is not UTF-8")?;
        with_session(h, |s| {
            let o = ens::run(s, &ens::Lookup::Address(name.to_string()))?;
            Ok(serde_json::to_vec(&ens::outcome_json(s, &o))?)
        })
    })())
}

/// Looks up another record of an ENS name in world `h` ([`ens::run`]): the input is
/// JSON, `{"kind": "text", "name", "key"}` for a text record (ENSIP-5) or `{"kind":
/// "contenthash", "name"}` for the content hash (ENSIP-7), the name normalized
/// (ENSIP-15). Returns the outcome as JSON ([`ens::outcome_json`]).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_ens_record(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        let v = json_in(b)?;
        let name = v["name"]
            .as_str()
            .context("a record lookup without its name")?
            .to_string();
        let lookup = match v["kind"].as_str() {
            Some("text") => ens::Lookup::Text(
                name,
                v["key"]
                    .as_str()
                    .context("a text record without its key")?
                    .to_string(),
            ),
            Some("contenthash") => ens::Lookup::Contenthash(name),
            other => bail!("no ENS record kind {other:?}: text or contenthash"),
        };
        with_session(h, |s| {
            let o = ens::run(s, &lookup)?;
            Ok(serde_json::to_vec(&ens::outcome_json(s, &o))?)
        })
    })())
}

/// Looks up the primary ENS name of an address in world `h` ([`ens::run`]): the input is
/// the address, 20 bytes. Returns the outcome as JSON ([`ens::outcome_json`]).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn evm_ens_name(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish((|| {
        let address: [u8; 20] = b
            .try_into()
            .map_err(|_| anyhow!("an address is 20 bytes, not {}", b.len()))?;
        with_session(h, |s| {
            let o = ens::run(s, &ens::Lookup::Name(address))?;
            Ok(serde_json::to_vec(&ens::outcome_json(s, &o))?)
        })
    })())
}

/// Drops world `h` and the state it holds.
#[unsafe(no_mangle)]
pub extern "C" fn evm_drop(h: u32) -> i32 {
    finish(SESSIONS.with(|c| {
        c.borrow_mut()
            .live
            .remove(&h)
            .map(|_| Vec::new())
            .ok_or_else(|| anyhow!("no EVM world {h}"))
    }))
}

// getrandom 0.2, through k256's rand_core, has no entropy source on
// wasm32-unknown-unknown short of importing JavaScript. A view call needs none: every
// request for it is refused, and the module still imports nothing.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
getrandom::register_custom_getrandom!(no_entropy);

#[cfg(test)]
mod tests;

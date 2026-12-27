#![forbid(unsafe_code)]
//! Runs approved event transforms in a WebAssembly sandbox. Guests get no
//! imports, one fresh instance per event and hard resource budgets. This
//! crate is not linked into the server.
//!
//! Calls block. Run them outside asynchronous executor threads.

pub mod registry;

use iam_core::plugin_catalog::{Binding, Capability, Catalog, Manifest};
use plugin_contract::{exports, Event, HOST_API, MAX_EVENT};
use registry::{Approval, Registry};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use uuid::Uuid;
use wasmtime::{
    Config, Engine, ExternType, Instance, Module, ResourceLimiter, Store, Trap, TypedFunc, ValType,
};

/// Largest module in bytes. This also bounds compilation work.
pub const MAX_MODULE: usize = 256 * 1024;
const MAX_MEMORY: usize = 16 << 20;
const MAX_TOTAL: usize = 64;
const TABLE_ELEMENTS: usize = 1024;
const STACK: usize = 256 * 1024;
const TICK: Duration = Duration::from_millis(10);

/// Carries no guest message, address, identifier or event content.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// Policy, scope, signature, compatibility or lookup failure.
    Denied,
    /// A concurrency quota is full. The event grant was not spent.
    Busy,
    /// The guest hit its fuel, time, memory or stack budget.
    Exhausted,
    /// The guest trapped, rejected the event or returned invalid output.
    Guest,
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Linear memory in bytes, at most 16 MiB.
    pub memory: usize,
    pub fuel: u64,
    /// Wall-clock bound for one guest, at most 30 seconds.
    pub deadline: Duration,
    /// Concurrent guests for one realm, at most `total`.
    pub per_realm: usize,
    /// Concurrent guests in this host, at most 64.
    pub total: usize,
}

impl Limits {
    fn valid(&self) -> bool {
        (1..=MAX_MEMORY).contains(&self.memory)
            && self.fuel > 0
            && !self.deadline.is_zero()
            && self.deadline <= Duration::from_secs(30)
            && (1..=MAX_TOTAL).contains(&self.total)
            && (1..=self.total).contains(&self.per_realm)
    }
}

type Usage = Arc<Mutex<HashMap<Uuid, usize>>>;

/// Returns its slot on every exit path, including unwinding.
struct Permit {
    usage: Usage,
    realm: Uuid,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = usage.get_mut(&self.realm) {
            *count -= 1;
            if *count == 0 {
                usage.remove(&self.realm);
            }
        }
    }
}

/// Denies growth beyond the budget and remembers that it did.
struct Budget {
    memory: usize,
    exceeded: bool,
}

impl Budget {
    fn check(&mut self, allowed: bool) -> wasmtime::Result<bool> {
        if allowed {
            return Ok(true);
        }
        self.exceeded = true;
        // An error traps the guest instead of letting it retry.
        Err(wasmtime::Error::msg("budget"))
    }
}

impl ResourceLimiter for Budget {
    fn memory_growing(
        &mut self,
        _: usize,
        desired: usize,
        _: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.check(desired <= self.memory)
    }
    fn table_growing(
        &mut self,
        _: usize,
        desired: usize,
        _: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.check(desired <= TABLE_ELEMENTS)
    }
    fn instances(&self) -> usize {
        1
    }
    fn memories(&self) -> usize {
        1
    }
    fn tables(&self) -> usize {
        1
    }
}

/// A compiled module tied to the approval that admitted it.
pub struct Loaded {
    approval: Approval,
    module: Module,
}

impl Loaded {
    pub fn manifest(&self) -> Manifest {
        self.approval.manifest()
    }
}

pub struct Host {
    engine: Engine,
    limits: Limits,
    usage: Usage,
    loading: Mutex<()>,
}

impl Host {
    pub fn new(limits: Limits) -> Result<Self, Failure> {
        if !limits.valid() {
            return Err(Failure::Denied);
        }
        let mut config = Config::new();
        config
            .consume_fuel(true)
            .epoch_interruption(true)
            .max_wasm_stack(STACK)
            .cranelift_nan_canonicalization(true)
            .wasm_relaxed_simd(false)
            .wasm_simd(false)
            .wasm_multi_memory(false)
            .wasm_memory64(false)
            .wasm_tail_call(false);
        let engine = Engine::new(&config).map_err(|_| Failure::Denied)?;
        let weak = engine.weak();
        // The ticker stops with the last engine reference. Without a ticker
        // there is no deadline, so failure to start it is fatal.
        thread::Builder::new()
            .name("plugin-deadline".into())
            .spawn(move || {
                while let Some(engine) = weak.upgrade() {
                    engine.increment_epoch();
                    drop(engine);
                    thread::sleep(TICK);
                }
            })
            .map_err(|_| Failure::Denied)?;
        Ok(Self {
            engine,
            limits,
            usage: Usage::default(),
            loading: Mutex::new(()),
        })
    }

    /// Guests currently running for one realm.
    pub fn active(&self, realm: Uuid) -> usize {
        let usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        usage.get(&realm).copied().unwrap_or(0)
    }

    fn permit(&self, realm: Uuid) -> Result<Permit, Failure> {
        let mut usage = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        let used = usage.get(&realm).copied().unwrap_or(0);
        if used >= self.limits.per_realm || usage.values().sum::<usize>() >= self.limits.total {
            return Err(Failure::Busy);
        }
        usage.insert(realm, used + 1);
        Ok(Permit {
            usage: self.usage.clone(),
            realm,
        })
    }

    /// Compile approved bytes, one module at a time. Any import is a request
    /// for ambient authority and is denied.
    pub fn load(&self, approval: &Approval, bytes: &[u8]) -> Result<Loaded, Failure> {
        if bytes.len() > MAX_MODULE
            || approval.manifest().digest != <[u8; 32]>::from(Sha256::digest(bytes))
        {
            return Err(Failure::Denied);
        }
        let _one = self.loading.try_lock().map_err(|_| Failure::Busy)?;
        let module = Module::from_binary(&self.engine, bytes).map_err(|_| Failure::Denied)?;
        let function = |name, parameters| match module.get_export(name) {
            Some(ExternType::Func(f)) => {
                f.params().len() == parameters
                    && f.params().all(|t| matches!(t, ValType::I32))
                    && f.results().len() == 1
                    && f.results().all(|t| matches!(t, ValType::I32))
            }
            _ => false,
        };
        if module.imports().len() != 0
            || !matches!(module.get_export("memory"), Some(ExternType::Memory(_)))
            || ![exports::API, exports::INPUT, exports::OUTPUT]
                .iter()
                .all(|name| function(name, 0))
            || !function(exports::TRANSFORM, 1)
        {
            return Err(Failure::Denied);
        }
        Ok(Loaded {
            approval: approval.copy(),
            module,
        })
    }

    /// Spend one event grant and run the guest once. The grant is consumed
    /// before any guest instruction. No lock is held while the guest runs.
    /// Any catalog change or registry revocation in the meantime discards
    /// the output, even if the change concerned another version.
    pub fn redeem(
        &self,
        registry: &Mutex<Registry>,
        catalog: &Mutex<Catalog>,
        loaded: &Loaded,
        expected_revision: u64,
        event: Uuid,
        input: &Event,
    ) -> Result<Event, Failure> {
        let manifest = loaded.manifest();
        let allowed = || {
            registry
                .lock()
                .is_ok_and(|registry| registry.allows(&loaded.approval))
        };
        let bytes = input.encode();
        let _permit = self.permit(manifest.realm)?;
        if !allowed() {
            return Err(Failure::Denied);
        }
        let consumed = {
            let mut catalog = catalog.lock().map_err(|_| Failure::Denied)?;
            let binding = Binding {
                realm: manifest.realm,
                plugin: manifest.plugin,
                manifest,
                event,
            };
            catalog
                .consume(
                    expected_revision,
                    Some(binding),
                    Capability::TransformEvent,
                    bytes.len(),
                )
                .map_err(|_| Failure::Denied)?;
            catalog.revision()
        };
        let output = self.execute(&loaded.module, &bytes)?;
        let unchanged = catalog
            .lock()
            .is_ok_and(|catalog| catalog.revision() == consumed);
        if !unchanged || !allowed() {
            return Err(Failure::Denied);
        }
        output
            .derives_from(input)
            .then_some(output)
            .ok_or(Failure::Guest)
    }

    fn execute(&self, module: &Module, input: &[u8]) -> Result<Event, Failure> {
        let mut store = Store::new(
            &self.engine,
            Budget {
                memory: self.limits.memory,
                exceeded: false,
            },
        );
        store.limiter(|budget| budget);
        store
            .set_fuel(self.limits.fuel)
            .map_err(|_| Failure::Denied)?;
        let ticks = self.limits.deadline.as_millis().div_ceil(TICK.as_millis());
        store.set_epoch_deadline(ticks as u64 + 1);
        match exchange(&mut store, module, input) {
            Ok(bytes) => Event::decode(&bytes).map_err(|_| Failure::Guest),
            Err(error) => {
                let trap = error.downcast_ref::<Trap>();
                let budget = matches!(
                    trap,
                    Some(Trap::OutOfFuel | Trap::Interrupt | Trap::StackOverflow)
                );
                Err(if budget || store.data().exceeded {
                    Failure::Exhausted
                } else {
                    Failure::Guest
                })
            }
        }
    }
}

/// Instantiate, copy the event in, run once and copy the result out. Guest
/// addresses and lengths are untrusted. The runtime checks memory bounds.
fn exchange(store: &mut Store<Budget>, module: &Module, input: &[u8]) -> wasmtime::Result<Vec<u8>> {
    let invalid = || wasmtime::Error::msg("invalid guest");
    // This also runs any start function, under the same budgets.
    let instance = Instance::new(&mut *store, module, &[])?;
    let memory = instance
        .get_memory(&mut *store, "memory")
        .ok_or_else(invalid)?;
    let read = |store: &mut Store<Budget>, name| {
        let f: TypedFunc<(), i32> = instance.get_typed_func(&mut *store, name)?;
        f.call(store, ())
    };
    if read(store, exports::API)? != i32::from(HOST_API) {
        return Err(invalid());
    }
    let address = usize::try_from(read(store, exports::INPUT)?)?;
    memory.write(&mut *store, address, input)?;
    let transform: TypedFunc<i32, i32> =
        instance.get_typed_func(&mut *store, exports::TRANSFORM)?;
    let length = usize::try_from(transform.call(&mut *store, i32::try_from(input.len())?)?)?;
    if length > MAX_EVENT {
        return Err(invalid());
    }
    let address = usize::try_from(read(store, exports::OUTPUT)?)?;
    let mut output = vec![0; length];
    memory.read(&*store, address, &mut output)?;
    Ok(output)
}

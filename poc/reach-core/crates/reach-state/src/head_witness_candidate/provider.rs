//! Isolated conformance harness for a provider-owned authenticated CAS.
//! Not a production transport, service, key distribution or rollback anchor.
//! Each call runs a separate fixture process. The fixture's persistent slot
//! lives outside the client metadata; same-host rollback is not qualified.
use super::*;
use hmac::{Hmac, Mac};
use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const FIXTURE_KEY: [u8; 32] = [0xa7; 32];
const LIMIT: usize = 16 * 1024;
const RECORD: &str = "provider-slot.json";
const REQUEST: &[u8] = b"reach/witness-fixture/request/v1";
const RESPONSE: &[u8] = b"reach/witness-fixture/response/v1";
const STORAGE: &[u8] = b"reach/witness-fixture/slot/v1";

fn mac(key: &[u8; 32], domain: &[u8], body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key");
    mac.update(domain);
    mac.update(&[0]);
    mac.update(body);
    mac
}

fn seal(key: &[u8; 32], domain: &[u8], value: &Value) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    let tag: [u8; 32] = mac(key, domain, &body).finalize().into_bytes().into();
    let bytes = serde_json::to_vec(&json!({"body": value, "tag": tag}))?;
    if bytes.len() > LIMIT {
        return Err(invalid("fixture witness envelope too large"));
    }
    Ok(bytes)
}

fn unseal(key: &[u8; 32], domain: &[u8], bytes: &[u8]) -> io::Result<Value> {
    if bytes.len() > LIMIT {
        return Err(invalid("fixture witness envelope too large"));
    }
    let envelope: Value = serde_json::from_slice(bytes)?;
    let body = envelope["body"].clone();
    let tag: [u8; 32] = serde_json::from_value(envelope["tag"].clone())?;
    if envelope != json!({"body": body, "tag": tag}) {
        return Err(invalid("fixture witness envelope shape"));
    }
    mac(key, domain, &serde_json::to_vec(&body)?)
        .verify_slice(&tag)
        .map_err(|_| invalid("fixture witness authentication failed"))?;
    Ok(body)
}

fn slot_value(id: Uuid, state: Option<&Snapshot>) -> Value {
    json!({"slot":id.to_string(),"snapshot":state.map(snapshot_value)})
}

fn read_slot_value(raw: &[u8], key: &[u8; 32], id: Uuid) -> io::Result<Option<Snapshot>> {
    let body = unseal(key, STORAGE, raw)?;
    let snapshot = if body["snapshot"].is_null() {
        None
    } else {
        Some(parse_snapshot(&body["snapshot"])?)
    };
    if body != slot_value(id, snapshot.as_ref())
        || snapshot.as_ref().is_some_and(|s| s.current.store != id)
    {
        return Err(invalid("fixture witness slot mismatch"));
    }
    Ok(snapshot)
}

// Explicit fixture administration only. Never called by the RPC server,
// startup or recovery. The path must not already exist.
pub(super) fn provision(root: &Path, id: Uuid) -> io::Result<()> {
    if id.is_nil() {
        return Err(invalid("fixture witness nil slot"));
    }
    crate::private_dir(root)?;
    let store = StateStore::open(root.join("state"))?;
    let mut txn = store.begin()?;
    txn.put(
        "",
        RECORD,
        seal(&FIXTURE_KEY, STORAGE, &slot_value(id, None))?,
    )?;
    txn.commit()
}

fn execute(root: &Path, id: Uuid, key: &[u8; 32], request: &[u8]) -> io::Result<Vec<u8>> {
    // The caller and response are authenticated before any authority is
    // consulted. The request digest binds replies to a fresh client nonce.
    let body = unseal(key, REQUEST, request)?;
    let nonce = parse_id(&body["nonce"])?;
    let operation = body["operation"]
        .as_str()
        .ok_or_else(|| invalid("fixture operation"))?;
    let input = body["input"].clone();
    if body
        != json!({"slot":id.to_string(),"nonce":nonce.to_string(),"operation":operation,"input":input})
    {
        return Err(invalid("fixture request scope or shape"));
    }
    // No create or recovery from missing storage; no arbitrary slot ID.
    let store = StateStore::open_existing(root.join("state"))?;
    let mut txn = store.begin()?;
    let raw = txn
        .get("", RECORD)?
        .ok_or_else(|| invalid("fixture provider slot missing"))?;
    let mut state = read_slot_value(raw, key, id)?;
    let before = state.clone();
    match operation {
        "read" if input.is_null() => (),
        "enroll" => {
            let head = parse_head(&input)?;
            if input != head_value(&head) || head.store != id || head.seq != 0 || state.is_some() {
                return Err(invalid("fixture enrollment conflict"));
            }
            state = Some(Snapshot {
                current: head,
                epoch: 0,
                pending: None,
            });
        }
        "prepare" | "finalize" => {
            let step = parse_transition(&input)?;
            let snapshot = state
                .as_mut()
                .ok_or_else(|| invalid("fixture slot vacant"))?;
            if step.prior.store != id {
                return Err(invalid("fixture transition scope"));
            }
            if operation == "prepare" {
                snapshot.prepare(&step)?;
            } else {
                snapshot.finalize(&step)?;
            }
        }
        "fence" => {
            let head = parse_head(&input["head"])?;
            let epoch = input["epoch"]
                .as_u64()
                .ok_or_else(|| invalid("fixture fence epoch"))?;
            if input != json!({"head":head_value(&head),"epoch":epoch}) || head.store != id {
                return Err(invalid("fixture fence scope or shape"));
            }
            state
                .as_mut()
                .ok_or_else(|| invalid("fixture slot vacant"))?
                .fence(&head, epoch)?;
        }
        _ => return Err(invalid("fixture unsupported operation")),
    }
    if state != before {
        txn.put(
            "",
            RECORD,
            seal(key, STORAGE, &slot_value(id, state.as_ref()))?,
        )?;
    }
    txn.commit()?;
    // Only produce a success response after the provider transaction commits.
    let digest: [u8; 32] = Sha256::digest(request).into();
    seal(
        key,
        RESPONSE,
        &json!({"request":digest,"slot":slot_value(id,state.as_ref())}),
    )
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut size = [0u8; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > LIMIT {
        return Err(invalid("fixture frame length"));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(invalid("fixture frame length"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)
}

struct Process {
    child: Child,
    socket: PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

pub(super) struct ProcessTransport {
    root: PathBuf,
    id: Uuid,
    pub(super) lose_ack: AtomicBool,
}

impl ProcessTransport {
    pub(super) fn new(root: PathBuf, id: Uuid) -> Self {
        Self {
            root,
            id,
            lose_ack: AtomicBool::new(false),
        }
    }

    pub(super) fn exchange(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        // Unique fixture-local private socket. No listening service survives
        // the request and no credentials or production endpoints are used.
        let socket = self.root.join(format!("r-{}", Uuid::new_v4().simple()));
        let listener = UnixListener::bind(&socket)?;
        let child = match Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "head_witness_candidate::provider::provider_process_child",
            ])
            .env("REACH_PROVIDER_FIXTURE_ROOT", &self.root)
            .env("REACH_PROVIDER_FIXTURE_ID", self.id.to_string())
            .env("REACH_PROVIDER_FIXTURE_SOCKET", &socket)
            .env(
                "REACH_PROVIDER_FIXTURE_LOSE_ACK",
                if self.lose_ack.swap(false, Ordering::SeqCst) {
                    "1"
                } else {
                    "0"
                },
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                let _ = fs::remove_file(&socket);
                return Err(e);
            }
        };
        let mut process = Process { child, socket };
        listener.set_nonblocking(true)?;
        let start = Instant::now();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if process.child.try_wait()?.is_some()
                        || start.elapsed() >= Duration::from_secs(5)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "fixture provider did not connect",
                        ));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_frame(&mut stream, request)?;
        read_frame(&mut stream)
    }
}

#[test]
fn provider_process_child() {
    let Some(root) = std::env::var_os("REACH_PROVIDER_FIXTURE_ROOT") else {
        return;
    };
    let id = Uuid::parse_str(&std::env::var("REACH_PROVIDER_FIXTURE_ID").unwrap()).unwrap();
    let socket = std::env::var_os("REACH_PROVIDER_FIXTURE_SOCKET").unwrap();
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let bytes = read_frame(&mut stream).unwrap();
    // Authentication or CAS denial closes the connection; never manufactures
    // a positive response, and never changes state on rejected input.
    if let Ok(response) = execute(Path::new(&root), id, &FIXTURE_KEY, &bytes) {
        if std::env::var("REACH_PROVIDER_FIXTURE_LOSE_ACK").as_deref() == Ok("1") {
            return;
        }
        write_frame(&mut stream, &response).unwrap();
    }
}

type Exchange = dyn Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync;
pub(super) struct Client {
    id: Uuid,
    key: zeroize::Zeroizing<[u8; 32]>,
    exchange: Box<Exchange>,
}
impl Client {
    pub(super) fn new(
        id: Uuid,
        exchange: impl Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self::with_key(id, FIXTURE_KEY, exchange)
    }
    pub(super) fn with_key(
        id: Uuid,
        key: [u8; 32],
        exchange: impl Fn(&[u8]) -> io::Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            id,
            key: zeroize::Zeroizing::new(key),
            exchange: Box::new(exchange),
        }
    }
    fn call(&self, operation: &str, input: Value) -> io::Result<Option<Snapshot>> {
        let request = seal(
            &self.key,
            REQUEST,
            &json!({"slot":self.id.to_string(),"nonce":Uuid::new_v4().to_string(),"operation":operation,"input":input}),
        )?;
        let response = (self.exchange)(&request)?;
        let body = unseal(&self.key, RESPONSE, &response)?;
        let digest: [u8; 32] = Sha256::digest(&request).into();
        let slot = &body["slot"];
        let state = if slot["snapshot"].is_null() {
            None
        } else {
            Some(parse_snapshot(&slot["snapshot"])?)
        };
        if body != json!({"request":digest,"slot":slot_value(self.id,state.as_ref())})
            || state.as_ref().is_some_and(|s| s.current.store != self.id)
        {
            return Err(invalid("fixture witness response binding"));
        }
        Ok(state)
    }
}
impl Witness for Client {
    fn read_slot(&self, store: Uuid) -> io::Result<Option<Snapshot>> {
        if store != self.id {
            return Err(invalid("fixture client scope"));
        }
        self.call("read", Value::Null)
    }
    fn read(&self, store: Uuid) -> io::Result<Snapshot> {
        self.read_slot(store)?
            .ok_or_else(|| invalid("fixture provider slot vacant"))
    }
    fn enroll(&self, head: &Head) -> io::Result<()> {
        let state = self.call("enroll", head_value(head))?;
        if state
            != Some(Snapshot {
                current: head.clone(),
                epoch: 0,
                pending: None,
            })
        {
            return Err(invalid("fixture enroll response"));
        }
        Ok(())
    }
    fn prepare(&self, step: &Transition) -> io::Result<()> {
        let state = self.call("prepare", transition_value(step))?;
        if state
            != Some(Snapshot {
                current: step.prior.clone(),
                epoch: step.epoch,
                pending: Some(step.clone()),
            })
        {
            return Err(invalid("fixture prepare response"));
        }
        Ok(())
    }
    fn finalize(&self, step: &Transition) -> io::Result<()> {
        let state = self.call("finalize", transition_value(step))?;
        if !state
            .is_some_and(|s| s.current == step.next && s.pending.is_none() && s.epoch >= step.epoch)
        {
            return Err(invalid("fixture finalize response"));
        }
        Ok(())
    }
    fn fence(&self, head: &Head, epoch: u64) -> io::Result<()> {
        let next = epoch
            .checked_add(1)
            .ok_or_else(|| invalid("fixture epoch exhausted"))?;
        let state = self.call("fence", json!({"head":head_value(head),"epoch":epoch}))?;
        if state
            != Some(Snapshot {
                current: head.clone(),
                epoch: next,
                pending: None,
            })
        {
            return Err(invalid("fixture fence response"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod conformance {
    use super::*;

    struct Lab {
        root: PathBuf,
        core: PathBuf,
        provider: PathBuf,
        stages: PathBuf,
        id: Uuid,
        key: Arc<NativeIntentKey>,
    }
    impl Lab {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("reach-wit-rpc-{}", Uuid::new_v4()));
            crate::private_dir(&root).unwrap();
            let core = root.join("core");
            let provider = root.join("provider");
            let stages = root.join("stages");
            crate::private_dir(&core).unwrap();
            crate::private_dir(&stages).unwrap();
            let id = Uuid::new_v4();
            provision(&provider, id).unwrap();
            Self {
                root,
                core,
                provider,
                stages,
                id,
                key: Arc::new(NativeIntentKey::from_state_key(&[42; 32])),
            }
        }
        fn transport(&self) -> Arc<ProcessTransport> {
            Arc::new(ProcessTransport::new(self.provider.clone(), self.id))
        }
        fn client(&self) -> Arc<Client> {
            let t = self.transport();
            Arc::new(Client::new(self.id, move |bytes| t.exchange(bytes)))
        }
        fn guard(&self, witness: Arc<dyn Witness>) -> Arc<Guard> {
            Arc::new(Guard {
                id: self.id,
                key: self.key.clone(),
                witness,
                stages: self.stages.clone(),
                fault: Mutex::new(None),
                backup_stop: None,
            })
        }
        fn instance(&self) -> crate::StateInstance {
            crate::StateInstance::acquire(&self.core).unwrap()
        }
        fn enroll(&self, guard: &Arc<Guard>) {
            let s = self.instance().open_metadata(true).unwrap();
            guard.enroll_new(&s).unwrap();
        }
        fn commit(s: &StateStore, n: u64) -> io::Result<()> {
            let mut tx = s.begin()?;
            tx.put("lease", "fixture.json", n.to_string().into_bytes())?;
            tx.commit()
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn authenticated_provider_startup_and_full_recovery_across_processes() {
        let lab = Lab::new();
        let transport = lab.transport();
        let id = lab.id;
        let client = Arc::new(Client::new(id, move |bytes| transport.exchange(bytes)));
        let guard = lab.guard(client.clone());
        assert!(guard.open_bound(lab.instance()).is_err());
        assert!(!lab.core.join("metadata").exists());
        lab.enroll(&guard);
        let serving = guard.open_bound(lab.instance()).unwrap();
        let first = client.read(id).unwrap();
        assert_eq!(first.current.seq, 0);
        assert!(crate::StateInstance::acquire(&lab.core).is_err());
        let before = serving.read_snapshot().unwrap();
        Lab::commit(&serving, 1).unwrap();
        let latest = serving.read_snapshot().unwrap();
        let state = client.read(id).unwrap();
        assert_eq!(state.current.seq, 1);
        drop(serving);
        // A brand-new provider client and process must see the same slot;
        // local authenticated rollback cannot be mistaken for current state.
        let reopened_client = lab.client();
        assert_eq!(reopened_client.read(id).unwrap(), state);
        let raw = lab.instance().open_metadata(false).unwrap();
        {
            let _lock = raw.lock().unwrap();
            raw.publish(&before, None, || Ok(())).unwrap();
        }
        drop(raw);
        let guard = lab.guard(reopened_client.clone());
        assert!(guard.open_bound(lab.instance()).is_err());
        assert!(guard.recover_bound(lab.instance()).is_err());
        let raw = lab.instance().open_metadata(false).unwrap();
        {
            let _lock = raw.lock().unwrap();
            raw.publish(&latest, None, || Ok(())).unwrap();
        }
        drop(raw);
        let unavailable = lab.guard(Arc::new(Client::new(id, |_| {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "fixture outage",
            ))
        })));
        assert!(unavailable.open_bound(lab.instance()).is_err());
        let s = guard.open_bound(lab.instance()).unwrap();
        assert!(s.read_snapshot().unwrap() == latest);
        Lab::commit(&s, 2).unwrap();
        drop(s);
        assert_eq!(reopened_client.read(id).unwrap().current.seq, 2);
    }

    #[test]
    fn authenticated_provider_rejects_wrong_key_scope_tamper_and_replayed_reply() {
        let lab = Lab::new();
        let client = lab.client();
        let guard = lab.guard(client.clone());
        lab.enroll(&guard);
        let expected = client.read(lab.id).unwrap();
        let t = lab.transport();
        let bad = Client::with_key(lab.id, [0x55; 32], move |bytes| t.exchange(bytes));
        assert!(bad.read(lab.id).is_err());
        let t = lab.transport();
        let other = Uuid::new_v4();
        let wrong = Client::new(other, move |bytes| t.exchange(bytes));
        assert!(wrong.read(other).is_err());
        // Response from one successful read cannot authenticate a different
        // read, even when the durable head has not changed.
        let t = lab.transport();
        let cached = Arc::new(Mutex::new(None::<Vec<u8>>));
        let c = cached.clone();
        let replay = Client::new(lab.id, move |bytes| {
            let mut prior = c.lock().unwrap();
            if let Some(response) = prior.as_ref() {
                return Ok(response.clone());
            }
            let response = t.exchange(bytes)?;
            *prior = Some(response.clone());
            Ok(response)
        });
        assert_eq!(replay.read(lab.id).unwrap(), expected);
        assert!(replay.read(lab.id).is_err());
        let t = lab.transport();
        let corrupt = Client::new(lab.id, move |bytes| {
            let mut response: Value = serde_json::from_slice(&t.exchange(bytes)?)?;
            response["body"]["slot"]["snapshot"]["epoch"] = json!(123);
            Ok(serde_json::to_vec(&response)?)
        });
        assert!(corrupt.read(lab.id).is_err());
        assert_eq!(client.read(lab.id).unwrap(), expected);
        // Even a syntactically valid persisted record with an altered head
        // is not accepted. Absence never becomes a vacant authorized slot.
        let store = StateStore::open_existing(lab.provider.join("state")).unwrap();
        let mut tx = store.begin().unwrap();
        let original = tx.get("", RECORD).unwrap().unwrap().to_vec();
        let mut altered: Value = serde_json::from_slice(&original).unwrap();
        altered["body"]["snapshot"]["epoch"] = json!(123);
        tx.put("", RECORD, serde_json::to_vec(&altered).unwrap())
            .unwrap();
        tx.commit().unwrap();
        assert!(client.read_slot(lab.id).is_err());
        assert!(guard.open_bound(lab.instance()).is_err());
        let mut tx = store.begin().unwrap();
        tx.delete("", RECORD).unwrap();
        tx.commit().unwrap();
        assert!(client.read_slot(lab.id).is_err());
        let mut tx = store.begin().unwrap();
        tx.put("", RECORD, original).unwrap();
        tx.commit().unwrap();
        assert_eq!(client.read(lab.id).unwrap(), expected);
    }

    #[cfg(feature = "sqlite-candidate")]
    #[test]
    fn authenticated_provider_and_sqlite_candidate_share_guard_and_recovery_contract() {
        let lab = Lab::new();
        let t = lab.transport();
        let drop_prepare = Arc::new(AtomicBool::new(false));
        let flag = drop_prepare.clone();
        let client = Arc::new(Client::new(lab.id, move |bytes| {
            let request: Value = serde_json::from_slice(bytes)?;
            if request["body"]["operation"] == "prepare" && flag.swap(false, Ordering::SeqCst) {
                t.lose_ack.store(true, Ordering::SeqCst);
            }
            t.exchange(bytes)
        }));
        let guard = lab.guard(client.clone());
        // Explicit fixture genesis on SQLite, not a migration or fallback.
        let instance = lab.instance();
        let mut store =
            StateStore::open_sqlite_candidate(instance.root.join("metadata"), true).unwrap();
        store._instance = Some(Arc::new(instance));
        guard.enroll_new(&store).unwrap();
        drop(store);
        assert!(guard.open_bound(lab.instance()).is_err());
        let serving = guard.open_bound_sqlite(lab.instance(), false).unwrap();
        Lab::commit(&serving, 1).unwrap();
        let latest = serving.read_snapshot().unwrap();
        let backup = lab.root.join("sqlite-logical-backup");
        serving.snapshot_backup(&backup).unwrap();
        assert!(verified_backup(&backup).unwrap() == latest);
        drop_prepare.store(true, Ordering::SeqCst);
        assert!(Lab::commit(&serving, 2).is_err());
        assert!(serving.read_snapshot().unwrap() == latest);
        drop(serving);
        let restarted = lab.client();
        let guard = lab.guard(restarted.clone());
        assert!(guard.open_bound_sqlite(lab.instance(), false).is_err());
        let s = guard.open_bound_sqlite(lab.instance(), true).unwrap();
        assert_eq!(
            s.begin_read()
                .unwrap()
                .get("lease", "fixture.json")
                .unwrap(),
            Some(b"2".as_slice())
        );
        assert_eq!(restarted.read(lab.id).unwrap().current.seq, 2);
        assert!(s.restore_backup(&backup).is_err());
        Lab::commit(&s, 3).unwrap();
        drop(s);
        assert_eq!(restarted.read(lab.id).unwrap().current.seq, 3);
        assert!(guard.open_bound_sqlite(lab.instance(), false).is_ok());
    }

    #[test]
    fn authenticated_provider_lost_prepare_ack_requires_explicit_startup_recovery() {
        let lab = Lab::new();
        let t = lab.transport();
        let drop_prepare = Arc::new(AtomicBool::new(false));
        let flag = drop_prepare.clone();
        let client = Arc::new(Client::new(lab.id, move |bytes| {
            let request: Value = serde_json::from_slice(bytes)?;
            if request["body"]["operation"] == "prepare" && flag.swap(false, Ordering::SeqCst) {
                t.lose_ack.store(true, Ordering::SeqCst);
            }
            t.exchange(bytes)
        }));
        let guard = lab.guard(client.clone());
        lab.enroll(&guard);
        let serving = guard.open_bound(lab.instance()).unwrap();
        let before = serving.read_snapshot().unwrap();
        drop_prepare.store(true, Ordering::SeqCst);
        assert!(Lab::commit(&serving, 7).is_err());
        assert!(serving.read_snapshot().unwrap() == before);
        drop(serving);
        let restarted = lab.client();
        let remote = restarted.read(lab.id).unwrap();
        let pending = remote.pending.unwrap();
        assert_eq!(pending.next.seq, 1);
        let guard = lab.guard(restarted.clone());
        assert!(guard.open_bound(lab.instance()).is_err());
        assert!(restarted.fence(&pending.prior, pending.epoch).is_err());
        let recovered = guard.recover_bound(lab.instance()).unwrap();
        assert_eq!(
            recovered
                .begin_read()
                .unwrap()
                .get("lease", "fixture.json")
                .unwrap(),
            Some(b"7".as_slice())
        );
        let now = restarted.read(lab.id).unwrap();
        assert_eq!(now.current, pending.next);
        assert!(now.pending.is_none());
        assert!(restarted.prepare(&pending).is_err());
        Lab::commit(&recovered, 8).unwrap();
        assert_eq!(restarted.read(lab.id).unwrap().current.seq, 2);
    }
}

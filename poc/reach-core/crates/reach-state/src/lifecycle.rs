use super::*;
// The first eight bytes order requests by Unix second and a durable 24-bit
// sequence. The remaining 64 bits give a 2^-64 forgery probability per guess.
// UUID is the wire spelling only. No version or variant bits are discarded.
#[derive(Default, Clone, Copy)]
pub(super) struct RequestClock {
    pub(super) floor: u64,
    pub(super) last: u64,
    segments: u64,
    bytes: u64,
    head: [u8; 32],
    epoch: [u8; 16],
}

pub(super) fn seconds() -> io::Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("native clock unavailable"))
}

impl RequestClock {
    pub(super) fn time(&self) -> io::Result<u64> {
        Ok(seconds()?.max(self.last >> 24))
    }
    pub(super) fn read(txn: &Txn) -> io::Result<Self> {
        match txn.get(NS, HISTORY_MAC)? {
            None => Ok(Self::default()),
            Some(tag) if tag.len() == 32 => Ok(Self::default()),
            Some(tag) if tag.len() == 112 => Ok(Self {
                floor: u64::from_be_bytes(tag[..8].try_into().unwrap()),
                last: u64::from_be_bytes(tag[8..16].try_into().unwrap()),
                segments: u64::from_be_bytes(tag[16..24].try_into().unwrap()),
                bytes: u64::from_be_bytes(tag[24..32].try_into().unwrap()),
                head: tag[32..64].try_into().unwrap(),
                epoch: tag[64..80].try_into().unwrap(),
            }),
            _ => Err(invalid("invalid native clock")),
        }
    }

    pub(super) fn next(&mut self, key: &NativeIntentKey, now: u64) -> io::Result<Uuid> {
        use hmac::Mac;
        let time = now.max(self.last >> 24);
        let next = self
            .last
            .checked_add(1)
            .ok_or_else(|| invalid("native clock exhausted"))?
            .max(time << 24);
        if next >> 24 != time {
            return Err(invalid("native clock sequence exhausted"));
        }
        self.last = next;
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&next.to_be_bytes());
        let mut mac = key.mac(b"reach/native-request/v1");
        mac.update(&self.epoch);
        mac.update(&bytes[..8]);
        bytes[8..].copy_from_slice(&mac.finalize().into_bytes()[..8]);
        Ok(Uuid::from_bytes(bytes))
    }

    pub(super) fn check(&self, key: &NativeIntentKey, id: Uuid, now: u64) -> io::Result<()> {
        use hmac::Mac;
        let bytes = id.as_bytes();
        let mut mac = key.mac(b"reach/native-request/v1");
        mac.update(&self.epoch);
        mac.update(&bytes[..8]);
        mac.verify_truncated_left(&bytes[8..])
            .map_err(|_| invalid("invalid native request signature"))?;
        let issued = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        if issued < self.floor || issued > self.last || issued >> 24 > now.max(self.last >> 24) {
            return Err(invalid("native request outside accepted interval"));
        }
        Ok(())
    }

    pub(super) fn tag(&self, key: &NativeIntentKey, bytes: &[u8]) -> Vec<u8> {
        use hmac::Mac;
        let mut tag = self.floor.to_be_bytes().to_vec();
        tag.extend(self.last.to_be_bytes());
        tag.extend(self.segments.to_be_bytes());
        tag.extend(self.bytes.to_be_bytes());
        tag.extend(self.head);
        tag.extend(self.epoch);
        let mut mac = key.mac(b"reach/native-intent/history/v2");
        mac.update(&tag);
        mac.update(bytes);
        tag.extend(mac.finalize().into_bytes());
        tag
    }
}

/// How long a finished change stays among the active ones, and how far the floor moves at least at a time, in seconds. For
/// thirty days an old request is answered with what became of it. A server that writes more than its active part holds in
/// that time gives this up first, and never the new changes: a request below the floor is refused, not sent.
fn window(percent: usize) -> (u64, u64) {
    match percent {
        0..=50 => (30 * 86_400, 86_400),
        51..=75 => (86_400, 3_600),
        _ => (3_600, 300),
    }
}

impl NativeIntentKey {
    /// How full the active part is, by the nearest of its limits.
    fn fullness(&self, txn: &Txn) -> io::Result<usize> {
        let mut bytes = 0;
        for key in txn.keys(NS)? {
            bytes += txn.get(NS, &key)?.map_or(0, <[u8]>::len);
        }
        let (mut records, mut workflows) = (0, 0);
        visit_history(txn, |data, _, _| {
            records += data["records"].as_array().map_or(0, Vec::len);
            workflows += data["workflows"].as_array().map_or(0, Vec::len);
            Ok(())
        })?;
        Ok((bytes * 100 / MAX_HISTORY_BYTES)
            .max(records * 100 / MAX_HISTORY_RECORDS)
            .max(workflows * 100 / MAX_HISTORY_WORKFLOWS))
    }

    pub fn mint_request(&self, store: &StateStore) -> io::Result<Uuid> {
        let mut txn = store.begin_native()?;
        self.verify(&txn)?;
        let mut clock = RequestClock::read(&txn)?;
        let now = seconds()?;
        let id = clock.next(self, now)?;
        let (window, step) = window(self.fullness(&txn)?);
        let cutoff = (clock.last >> 24).saturating_sub(window) << 24;
        if cutoff > clock.floor && cutoff - clock.floor >= (step << 24) {
            txn = self.retire(txn, &mut clock, cutoff, |_| Ok(()))?;
        }
        let tag = clock.tag(self, txn.get(NS, FILE)?.unwrap());
        txn.put(NS, HISTORY_MAC, tag)?;
        txn.commit()?;
        Ok(id)
    }

    pub fn check_request(&self, store: &StateStore, id: Uuid) -> io::Result<()> {
        let txn = store.begin_read()?;
        self.authenticate_root(&txn)?;
        RequestClock::read(&txn)?.check(self, id, seconds()?)
    }
}

#[test]
fn a_busy_server_keeps_finished_changes_for_a_shorter_time_and_never_stops() {
    assert_eq!(window(0), (2_592_000, 86_400));
    assert_eq!(window(50).0, 2_592_000);
    assert_eq!(window(51).0, 86_400);
    assert_eq!(window(99).0, 3_600);
    for percent in 0..=100 {
        let (window, step) = window(percent);
        assert!(step < window, "the floor always gets there");
    }
}

#[test]
fn signed_request_clock_rejects_replay_below_floor_and_foreign_ids() {
    let key = NativeIntentKey::from_state_key(&[1; 32]);
    let other = NativeIntentKey::from_state_key(&[2; 32]);
    let mut clock = RequestClock::default();
    let first = clock.next(&key, 100).unwrap();
    let second = clock.next(&key, 90).unwrap();
    assert_ne!(first, second);
    assert!(clock.check(&key, first, 90).is_ok());
    assert!(clock.check(&other, first, 100).is_err());
    assert!(clock
        .check(&key, Uuid::from_u128(first.as_u128() ^ 1), 100)
        .is_err());
    clock.floor = clock.last;
    assert!(clock.check(&key, first, 100).is_err());
    assert!(clock.check(&key, second, 90).is_ok());
    let mut later = clock;
    let future = later.next(&key, 110).unwrap();
    assert!(clock.check(&key, future, 100).is_err());
}

impl NativeIntentKey {
    // A segment is durable before its head and floor enter the atomic snapshot.
    // A crash can leave an unreferenced file, never a missing dispatch marker.
    pub(super) fn retire(
        &self,
        mut txn: Txn,
        clock: &mut RequestClock,
        cutoff: u64,
        fault: impl Fn(&str) -> io::Result<()>,
    ) -> io::Result<Txn> {
        use hmac::Mac;
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
        if cutoff <= clock.floor {
            return Err(invalid("native archive floor must advance"));
        }
        let history = self.verified_history(&txn)?;
        let (mut active, cold) =
            archive_partition(encode_data(&history.records, &history.workflows)?)?;
        let mut past = json!({"previous":clock.head,"floor":cutoff,"records":[],"workflows":[]});
        for (name, part) in cold {
            let mut keep = std::collections::HashSet::new();
            let old = |v: &Value| -> bool {
                let Some(id) = v.as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                    return false;
                };
                let stamp = (id.as_u128() >> 64) as u64;
                stamp < cutoff
                    && RequestClock { floor: 0, ..*clock }
                        .check(self, id, clock.last >> 24)
                        .is_ok()
            };
            for row in part["records"].as_array().unwrap() {
                if !old(&row["request"])
                    || row["finished"]
                        .as_u64()
                        .is_none_or(|time| time >= cutoff >> 24)
                {
                    keep.insert(row["request"].as_str().unwrap());
                }
            }
            for row in part["workflows"].as_array().unwrap() {
                if !["request", "create", "replace"]
                    .iter()
                    .all(|k| old(&row[*k]) && !keep.contains(row[*k].as_str().unwrap()))
                {
                    for k in ["request", "create", "replace"] {
                        keep.insert(row[k].as_str().unwrap());
                    }
                }
            }
            for field in ["records", "workflows"] {
                for row in part[field].as_array().unwrap() {
                    let id = &row["request"];
                    let destination = if old(id) && !keep.contains(id.as_str().unwrap()) {
                        &mut past
                    } else {
                        &mut active
                    };
                    destination[field].as_array_mut().unwrap().push(row.clone());
                }
            }
            txn.delete(NS, &name)?;
        }
        if !past["records"].as_array().unwrap().is_empty() {
            let mut bytes = serde_json::to_vec(&past)?;
            let mut mac = self.mac(b"reach/native-segment/v1");
            mac.update(&bytes);
            clock.head = mac.finalize().into_bytes().into();
            bytes.extend(clock.head);
            let dir = txn.store.root.with_extension("native-past");
            match crate::private_dir(&dir) {
                Ok(()) => fs::File::open(dir.parent().unwrap())?.sync_all()?,
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(&dir)?.is_dir() => {}
                Err(e) => return Err(e),
            }
            let path = dir.join(Uuid::new_v4().to_string());
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            fault("created")?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::File::open(&dir)?.sync_all()?;
            fault("synced")?;
            if fs::read(path)? != bytes {
                return Err(invalid("native archive readback mismatch"));
            }
            fault("verified")?;
            clock.segments += 1;
            clock.bytes += bytes.len() as u64;
        }
        clock.floor = cutoff;
        active["version"] = json!(8);
        active.as_object_mut().unwrap().remove("archive");
        if active["workflows"].as_array().unwrap().is_empty() {
            active.as_object_mut().unwrap().remove("workflows");
            active["version"] = json!(7);
        }
        let mut staged = stage_archive(txn, PreparedArchive::from_data(active)?, self)?;
        let tag = clock.tag(self, staged.get(NS, FILE)?.unwrap());
        staged.put(NS, HISTORY_MAC, tag)?;
        Ok(staged)
    }

    pub fn recover_floor(&self, txn: &mut Txn) -> io::Result<()> {
        self.verify(txn)?;
        let mut clock = RequestClock::read(txn)?;
        // Exclude the entire recovery second, including IDs missing from the backup.
        let next = (seconds()?.max(clock.last >> 24) + 1) << 24;
        clock.floor = clock.floor.max(next);
        clock.last = clock.floor;
        // The old machine may have issued requests beyond both clocks after
        // this snapshot. Their signatures must never become valid here.
        clock.epoch = *Uuid::new_v4().as_bytes();
        let tag = clock.tag(self, txn.get(NS, FILE)?.unwrap());
        txn.put(NS, HISTORY_MAC, tag)
    }

    pub fn health(&self, txn: &Txn) -> io::Result<Value> {
        let history = self.verified_history(txn)?;
        let clock = RequestClock::read(txn)?;
        let uncertain: Vec<_> = history
            .records
            .iter()
            .filter(|r| r.phase == Phase::Dispatched)
            .collect();
        let oldest = uncertain
            .iter()
            .filter_map(|r| {
                let id = r.intent.request;
                RequestClock { floor: 0, ..clock }
                    .check(self, id, clock.last >> 24)
                    .ok()
                    .map(|_| (id.as_u128() >> 88) as u64)
            })
            .min();
        let usage = PreparedArchive::from_data(encode_data(&history.records, &history.workflows)?)?
            .usage()?;
        let reason = if usage.total_bytes >= MAX_HISTORY_BYTES || usage.active_bytes >= MAX_BYTES {
            Some("active bytes")
        } else if usage.active_records >= MAX_RECORDS || usage.total_records >= MAX_HISTORY_RECORDS
        {
            Some("active records")
        } else if usage.active_workflows >= MAX_WORKFLOWS
            || usage.total_workflows >= MAX_HISTORY_WORKFLOWS
        {
            Some("active workflow slots")
        } else {
            None
        };
        Ok(
            json!({"active":history.records.len(),"active_bytes":usage.committed_total_bytes,"uncertain":uncertain.len(),"oldest_request_seconds":oldest,
            "floor_seconds":clock.floor>>24,"archived_segments":clock.segments,"archived_bytes":clock.bytes,
            "accepting":reason.is_none(),"reason":reason}),
        )
    }
}

impl NativeIntentKey {
    /// Only explicit retention walks the past. Never infer eligibility from a
    /// filename or mtime. Even a crash orphan must carry an authenticated bound.
    pub fn retain_since(&self, store: &StateStore, before_seconds: u64) -> io::Result<usize> {
        use hmac::Mac;
        use std::fs;
        let txn = store.begin_native()?;
        self.verify(&txn)?;
        let floor = RequestClock::read(&txn)?.floor;
        let directory = store.root.with_extension("native-past");
        if !directory.try_exists()? {
            return Ok(0);
        }
        if !fs::symlink_metadata(&directory)?.is_dir() {
            return Err(invalid("invalid archive directory"));
        }
        let mut deleted = 0;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || !entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| Uuid::parse_str(s).is_ok())
            {
                continue;
            }
            let data = fs::read(entry.path())?;
            let Some(n) = data.len().checked_sub(32) else {
                continue;
            };
            let (body, tag) = data.split_at(n);
            let mut mac = self.mac(b"reach/native-segment/v1");
            mac.update(body);
            if mac.verify_slice(tag).is_err() {
                continue;
            }
            let value: Value = serde_json::from_slice(body)?;
            let upper = value["floor"]
                .as_u64()
                .ok_or_else(|| invalid("invalid archive floor"))?;
            if upper <= floor && (upper >> 24) <= before_seconds {
                fs::remove_file(entry.path())?;
                deleted += 1;
            }
        }
        fs::File::open(directory)?.sync_all()?;
        Ok(deleted)
    }
}

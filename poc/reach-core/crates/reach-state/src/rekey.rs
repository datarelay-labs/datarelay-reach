//! Moving the history of native changes under a new key, for a recovery: the key of the server that was lost, or that got
//! into other hands, authenticates nothing afterwards.
use super::*;
use zeroize::Zeroizing;

const CARRIED: &[u8] = b"reach/native-intent/carried/v1";

fn bytes(text: &str) -> io::Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(invalid("invalid sealed native material"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&text[i..i + 2], 16)
                .map_err(|_| invalid("invalid sealed native material"))
        })
        .collect()
}

fn text(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, b| {
            write!(&mut hex, "{b:02x}").expect("string write");
            hex
        })
}

impl NativeIntentKey {
    /// Every record stays, with its phase, its proof and its times. The digests that name an owner, a lease or an intent are
    /// replaced by digests of themselves: whoever owned the change had a Work that a recovery ends, so nobody derives them
    /// again. The target of a change whose outcome is not known is derived anew from what is sealed with it, so that the
    /// same thing is not changed a second time after the recovery either.
    pub fn rekey(&self, new: &NativeIntentKey, txn: &mut Txn) -> io::Result<()> {
        let mut history = self.verified_history(txn)?;
        let carried = |old: &str| new.digest_parts(CARRIED, &json!([old]));
        // The associated data of these names the owner, whom the record knows by a digest only. The history that holds them
        // was authenticated as a whole just now.
        let open = |sealed: &str| -> io::Result<Zeroizing<Vec<u8>>> {
            crate::legacy::open_authenticated(&self.recovery_key(), &bytes(sealed)?)
        };
        let seal = |plain: &[u8], request: &str, what: &str| -> io::Result<String> {
            let aad =
                serde_json::to_vec(&json!(["reach/native-intent/carried/v1", what, request]))?;
            Ok(text(&crate::legacy::seal_bytes(
                &new.recovery_key(),
                &aad,
                plain,
            )?))
        };
        for record in &mut history.records {
            let request = record.intent.request.to_string();
            let mut target = carried(&record.intent.target)?;
            if let Some(sealed) = &record.recovery {
                let plain = open(sealed)?;
                let material: Value = serde_json::from_slice(&plain)
                    .map_err(|_| invalid("invalid native recovery material"))?;
                let parts = json!([
                    material["origin"],
                    material["partition"],
                    material["resource_kind"],
                    material["resource_id"]
                ]);
                let label = b"reach/native-intent/target/v1";
                if self.digest_parts(label, &parts)? != record.intent.target {
                    return Err(invalid("native recovery material is not of its record"));
                }
                target = new.digest_parts(label, &parts)?;
                record.recovery = Some(seal(&plain, &request, "recovery")?);
            } else if record.phase.pending() {
                return Err(invalid("native intent recovery missing"));
            }
            if let Some(sealed) = &record.assigned_id {
                record.assigned_id = Some(seal(&open(sealed)?, &request, "assigned")?);
            }
            record.intent.scope = carried(&record.intent.scope)?;
            record.intent.intent = carried(&record.intent.intent)?;
            record.intent.target = target;
            for tag in [&mut record.owner_tag, &mut record.lease_tag] {
                if let Some(old) = tag.as_deref() {
                    *tag = Some(carried(old)?);
                }
            }
        }
        for row in &mut history.workflows {
            let request = field(row, "request")?.to_owned();
            let plain = open(field(row, "sealed")?)?;
            row["owner"] = json!(carried(field(row, "owner")?)?);
            row["sealed"] = json!(seal(&plain, &request, "workflow")?);
        }
        for name in txn.keys(NS)? {
            if name.starts_with(ARCHIVE_PREFIX) {
                txn.delete(NS, &name)?;
            }
        }
        txn.put(NS, KEY_FILE, new.anchor())?;
        let data = encode_data(&history.records, &history.workflows)?;
        stage_archive_in(txn, PreparedArchive::from_data(data)?, new)?;
        new.verify(txn)
    }

    fn anchor(&self) -> Vec<u8> {
        use hmac::Mac;
        self.mac(ANCHOR_LABEL).finalize().into_bytes().to_vec()
    }

    pub(crate) fn state_tag(&self) -> Vec<u8> {
        use hmac::Mac;
        self.mac(b"reach/state-key/check/v1")
            .finalize()
            .into_bytes()
            .to_vec()
    }

    pub(crate) fn is_state_tag(&self, tag: &[u8]) -> bool {
        use hmac::Mac;
        self.mac(b"reach/state-key/check/v1")
            .verify_slice(tag)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn material<'a>(id: &'a str, actor: &'a str) -> IntentMaterial<'a> {
        IntentMaterial {
            origin: "https://dp.example",
            actor,
            partition: &["tenant"],
            resource_kind: "case",
            resource_id: id,
            operation: "update",
            revisions: &["1"],
            canonical_input: b"{\"status\":\"new\"}",
        }
    }

    #[test]
    fn a_new_key_keeps_every_record_and_still_refuses_a_second_change_of_an_uncertain_target() {
        let root = std::env::temp_dir().join(format!("reach-rekey-test-{}", Uuid::new_v4()));
        crate::private_dir(&root).unwrap();
        let store = StateStore::open(root.join("state")).unwrap();
        let (old, new) = (
            NativeIntentKey::from_state_key(&[1; 32]),
            NativeIntentKey::from_state_key(&[2; 32]),
        );
        old.provision_new(&store).unwrap();
        let owner = NativeLedgerOwner::work("alice", "site", "ws_11111111111111111111111111111111")
            .unwrap();
        let reserve = |key: &NativeIntentKey, id: &str, owner: NativeLedgerOwner<'_>| {
            let request = key.mint_request(&store).unwrap();
            let intent = key
                .derive_from_store(&store, request, &material(id, "bob"))
                .unwrap();
            (
                request,
                key.reserve(&store, &intent, owner, "lease", |_| Ok(())),
                intent,
            )
        };
        let (sent, permit, _) = reserve(&old, "sent", owner);
        let Admission::Reserved(permit) = permit.unwrap() else {
            panic!("a first change is new");
        };
        assert!(old
            .begin_dispatch_owned(&store, permit, owner, "lease", |_| Ok(()))
            .unwrap());
        let (closed, permit, intent) = reserve(&old, "closed", owner);
        permit.unwrap();
        old.cancel_before_dispatch(&store, &intent, owner, |_| Ok(()))
            .unwrap();

        let mut txn = store.begin_native().unwrap();
        let before = old.verified_history(&txn).unwrap();
        old.rekey(&new, &mut txn).unwrap();
        new.recover_floor(&mut txn).unwrap();
        txn.commit().unwrap();

        let txn = store.begin_native().unwrap();
        assert!(old.verify(&txn).is_err());
        let after = new.verified_history(&txn).unwrap();
        drop(txn);
        assert_eq!(before.records.len(), after.records.len());
        for request in [sent, closed] {
            let find = |history: &LoadedHistory| {
                let record = history
                    .records
                    .iter()
                    .find(|r| r.intent.request == request)
                    .unwrap();
                (record.phase, record.nonce, record.finished, record.quiesced)
            };
            assert_eq!(find(&before), find(&after));
            assert!(new.check_request(&store, request).is_err());
        }
        // Nothing of the former key is left in what is written.
        let was: Vec<_> = before
            .records
            .iter()
            .flat_map(|r| {
                [
                    Some(r.intent.scope.clone()),
                    Some(r.intent.target.clone()),
                    Some(r.intent.intent.clone()),
                    r.owner_tag.clone(),
                    r.lease_tag.clone(),
                    r.recovery.clone(),
                ]
            })
            .flatten()
            .collect();
        let txn = store.begin_native().unwrap();
        for name in txn.keys(NS).unwrap() {
            let data = txn.get(NS, &name).unwrap().unwrap();
            for old in &was {
                assert!(
                    !data.windows(old.len()).any(|w| w == old.as_bytes()),
                    "{name}"
                );
            }
        }
        drop(txn);
        // The change that may have happened is not made a second time by anybody, and another one is.
        let other =
            NativeLedgerOwner::work("carol", "place", "ws_22222222222222222222222222222222")
                .unwrap();
        assert!(matches!(
            reserve(&new, "sent", other).1,
            Ok(Admission::TargetBusy)
        ));
        assert!(matches!(
            reserve(&new, "closed", other).1,
            Ok(Admission::Reserved(_))
        ));
        // And it can be done again.
        let third = NativeIntentKey::from_state_key(&[3; 32]);
        let mut txn = store.begin_native().unwrap();
        new.rekey(&third, &mut txn).unwrap();
        txn.commit().unwrap();
        assert!(matches!(
            reserve(&third, "sent", other).1,
            Ok(Admission::TargetBusy)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
}

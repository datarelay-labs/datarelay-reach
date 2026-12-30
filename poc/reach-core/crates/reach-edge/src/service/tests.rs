//! The service with a web server and a Core that are three small scripts: what they were told is in files, and a test can
//! make each of them fail.
use super::*;
use std::path::{Path, PathBuf};

struct Bench {
    root: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("reach-edge-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let bench = Self { root };
        // nginx reads its file at a reload and answers with what it read then.
        bench.script(
            "reload",
            "[ -e DIR/reload-broken ] && exit 1; cp DIR/nginx.conf DIR/nginx.read",
        );
        bench.script(
            "core",
            "echo x >> DIR/core-starts; [ -e DIR/core-broken ] && exit 1
if [ -e DIR/core-heals ] && [ \"$(wc -l < DIR/core-starts)\" -ge \"$(cat DIR/core-heals)\" ]; then rm -f DIR/core-silent; fi
exit 0",
        );
        bench.script(
            "curl",
            r#"for a; do url=$a; done
case "$url" in
  */__reach/edge)
    r=$(grep -o 'revision":[0-9]*' DIR/nginx.read | head -1 | cut -d: -f2)
    printf '{"revision":%s}\n200' "${r:-0}" ;;
  *) [ -e DIR/core-silent ] && printf '\n503' || printf '\n200' ;;
esac"#,
        );
        bench
    }

    fn script(&self, name: &str, body: &str) {
        let path = self.root.join(name);
        let body = body.replace("DIR", self.root.to_str().unwrap());
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn mark(&self, name: &str, there: bool) {
        let path = self.root.join(name);
        if there {
            fs::write(path, "").unwrap();
        } else {
            let _ = fs::remove_file(path);
        }
    }

    fn starts(&self) -> usize {
        fs::read_to_string(self.root.join("core-starts")).map_or(0, |text| text.lines().count())
    }

    fn open(&self) -> Edge {
        let at = |name: &str| self.root.join(name);
        let command = |name: &str| vec![at(name).display().to_string()];
        let mut edge = Edge::open(
            serde_json::from_value(json!({
                "socket": at("edge.sock"), "core_uid": 0, "state_dir": at("state"),
                "nginx_file": at("nginx.conf"), "nginx_test": ["/bin/true"], "nginx_reload": command("reload"),
                "core": "127.0.0.1:18548", "core_restart": command("core"), "origin_file": at("origin.json"),
                "curl": at("curl"), "certbot": null, "acme_webroot": at("acme"),
                "initial": {"host": "old.example.com", "https_port": 443, "http_port": 80, "http": "off",
                            "certificate_file": null, "key_file": null, "certbot_name": null}
            }))
            .unwrap(),
        )
        .unwrap();
        edge.reachable = Duration::from_millis(600);
        edge
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join("state/settings.json")).unwrap()).unwrap()
    }
}
impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A trial of another host that is live and waits.
fn on_trial(edge: &Edge) -> u64 {
    let mut inner = edge.lock();
    let kept = &mut inner.kept;
    let from = kept.active.clone();
    kept.active.host = "new.example.com".into();
    kept.desired = kept.active.clone();
    kept.revision += 1;
    kept.active_revision = kept.revision;
    let revision = kept.revision;
    kept.trial = Some(Trial {
        phase: Phase::Waiting,
        from,
        deadline: 0,
        actor: "boss".into(),
    });
    drop(inner);
    edge.serve().unwrap();
    replace(
        &edge.machine.origin_file,
        json!({"origin": "https://new.example.com"})
            .to_string()
            .as_bytes(),
        0o644,
    )
    .unwrap();
    revision
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn going_back_is_said_only_after_the_former_address_answered() {
    let bench = Bench::new("back");
    let edge = bench.open();
    edge.settle();
    let trial = on_trial(&edge);
    edge.go_back(trial, "Nobody confirmed the new address in time.");
    let state = edge.state();
    assert_eq!(state["standing"], "verified");
    assert_eq!(state["last"]["outcome"], "restored");
    assert_eq!(state["last"]["origin"], "https://new.example.com");
    assert_eq!(state["returning"], Value::Null);
    assert!(read(&bench.root.join("nginx.read")).contains("old.example.com"));
    assert!(read(&edge.machine.origin_file).contains("https://old.example.com"));
}

#[test]
fn a_web_server_that_does_not_reload_is_no_restore_and_is_tried_again() {
    let bench = Bench::new("reload");
    let edge = bench.open();
    edge.settle();
    let trial = on_trial(&edge);
    bench.mark("reload-broken", true);
    edge.go_back(trial, "The change was interrupted.");
    // The file is right. The service that runs still has the other one, and that is what is said.
    assert!(read(&edge.machine.nginx_file).contains("server_name old.example.com"));
    let state = edge.state();
    assert_eq!(state["standing"], "restore_failed");
    assert_eq!(state["last"]["outcome"], "restore_failed");
    assert!(state["returning"]["problem"]
        .as_str()
        .unwrap()
        .contains("reload"));
    // Nothing else is started on top of it.
    assert!(Edge::free(&edge.lock()).is_err());
    // It is on record as unfinished, so a service that starts again goes on with it.
    assert_eq!(bench.state()["returning"]["tries"], 1);
    drop(edge);
    let edge = bench.open();
    bench.mark("reload-broken", false);
    edge.settle();
    assert_eq!(edge.state()["standing"], "verified");
    assert_eq!(edge.state()["last"]["outcome"], "restored");
    assert!(Edge::free(&edge.lock()).is_ok());
}

#[test]
fn a_core_that_does_not_answer_at_the_former_address_is_no_restore() {
    let bench = Bench::new("core");
    let edge = bench.open();
    edge.settle();
    let trial = on_trial(&edge);
    bench.mark("core-silent", true);
    edge.go_back(trial, WENT_BACK);
    assert_eq!(edge.state()["standing"], "restore_failed");
    bench.mark("core-silent", false);
    let before = bench.starts();
    edge.bring_back();
    assert_eq!(edge.state()["standing"], "verified");
    assert_eq!(
        bench.starts(),
        before,
        "a Core that answers is not started again"
    );
}

#[test]
fn a_right_file_does_not_pass_for_a_running_configuration() {
    let bench = Bench::new("file");
    let edge = bench.open();
    edge.settle();
    assert_eq!(edge.state()["standing"], "verified");
    // The web server lost what it had read, while the file is as it should be.
    fs::write(bench.root.join("nginx.read"), "").unwrap();
    assert_eq!(edge.state()["standing"], "not_answering");
    edge.settle();
    assert_eq!(edge.state()["standing"], "verified");
}

#[test]
fn a_change_that_cannot_be_put_in_place_goes_back_and_says_both() {
    let bench = Bench::new("apply");
    let edge = bench.open();
    edge.settle();
    let trial = on_trial(&edge);
    edge.lock().kept.trial.as_mut().unwrap().phase = Phase::Applying;
    bench.mark("core-silent", true);
    // The Core answers from the start that takes it back to the former address, and not before.
    fs::write(
        bench.root.join("core-heals"),
        (bench.starts() + 2).to_string(),
    )
    .unwrap();
    edge.carry_out(trial);
    let state = edge.state();
    assert_eq!(
        (&state["standing"], &state["last"]["outcome"]),
        (&json!("verified"), &json!("restored"))
    );
    assert_eq!(state["origin"], "https://old.example.com");
}

#[test]
fn what_was_started_for_one_trial_does_nothing_to_the_next() {
    let bench = Bench::new("stale");
    let edge = bench.open();
    edge.settle();
    let first = on_trial(&edge);
    edge.go_back(first, WENT_BACK);
    let second = on_trial(&edge);
    assert_ne!(first, second);
    // A wish to go back and a change being put in place that were on their way since the first one.
    edge.go_back(first, WENT_BACK);
    edge.carry_out(first);
    let state = edge.state();
    assert_eq!(state["standing"], "trial");
    assert_eq!(state["trial"]["revision"], second.to_string());
    assert_eq!(state["origin"], "https://new.example.com");
}

#[test]
fn a_change_that_could_not_be_written_did_not_happen_and_the_file_is_never_older_than_what_counts()
{
    let bench = Bench::new("written");
    let edge = Arc::new(bench.open());
    edge.settle();
    let forget = || edge.answer("forget_former", Value::Null);
    let before = edge.state()["revision"].clone();
    // Nothing can be written: the place where the next file is made is taken.
    let taken = bench.root.join("state/settings.reach-next");
    fs::create_dir(&taken).unwrap();
    assert!(forget().is_err());
    assert_eq!(edge.state()["revision"], before);
    fs::remove_dir(&taken).unwrap();
    // Many at once: whoever comes last, the file says what the service says.
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                edge.change(|_, kept| {
                    kept.revision += 1;
                    Ok(())
                })
            });
        }
    });
    assert_eq!(
        edge.lock().kept.revision,
        bench.state()["revision"].as_u64().unwrap()
    );
    assert_eq!(
        edge.state()["revision"],
        (before.as_str().unwrap().parse::<u64>().unwrap() + 8).to_string()
    );
}

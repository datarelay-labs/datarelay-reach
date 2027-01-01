//! Writes the operator opens for one Work, through the public tool, the real Worker and a synthetic product.
//!
//! The tenant is not open by configuration. Four desks look at the same product at once: two Works of one connection,
//! one Work of another connection of the same person, and one of another person.
use super::*;
use crate::native_writes::{command, Request};
use reach_gateway::mcp::{BindingReply, BindingRuntime, Identity, ToolCall};
use reach_lease::{
    openings::{self, Opening},
    origins::{self, Origin, Outcome},
};

const TENANT: &str = "tenant-a";
const INDEX: &str = "aella-ser-2026.12.22-tenant-a";

struct Desk<'a> {
    app: &'a crate::Application,
    identity: Identity,
    work: String,
    site: &'a str,
    page: String,
}

impl<'a> Desk<'a> {
    /// Opens the site in the Work and proves the tenant there.
    async fn at(
        app: &'a crate::Application,
        who: [&str; 2],
        work: &str,
        site: &'a str,
    ) -> Desk<'a> {
        let desk = Self::opened(app, who, work, site).await;
        let v = desk.call("work.tenant.verify", json!({})).await;
        assert_eq!(v["status"], "OK", "{v}");
        desk
    }

    /// Opens the site in the Work, and no tenant yet.
    async fn opened(
        app: &'a crate::Application,
        who: [&str; 2],
        work: &str,
        site: &'a str,
    ) -> Desk<'a> {
        let [member, connection] = who;
        assert!(matches!(
            app.workers.open_for_connection(member, work, site).await,
            SiteActivation::Ready
        ));
        let page = app
            .workers
            .pages(member, work, site)
            .await
            .unwrap()
            .remove(0);
        Desk {
            app,
            identity: Identity {
                member: member.into(),
                connection: connection.into(),
            },
            work: work.into(),
            site,
            page,
        }
    }

    async fn new(app: &'a crate::Application, who: [&str; 2], site: &'a str) -> Desk<'a> {
        let works = &app.workers.settings.works;
        let work = works.open(who[0], who[1], "desk").unwrap().id;
        Self::at(app, who, &work, site).await
    }

    async fn call(&self, op: &str, mut p: Value) -> Value {
        p["selected_tenant_id"] = json!(TENANT);
        self.ask(op, p).await
    }

    /// Exactly these parameters, without the ID of a tenant beside them.
    async fn ask(&self, op: &str, p: Value) -> Value {
        let reply = self
            .app
            .runtime
            .tool(ToolCall {
                identity: &self.identity,
                session: "synthetic",
                name: "execute_operation",
                arguments: json!({"work_session":self.work,"site_id":self.site,"page_id":self.page,
                    "operation_id":op,"parameters":p}),
                deadline: fixture_bounds().deadline,
                cancellation: fixture_bounds().cancellation,
                resource_links: false,
                correlation: "00000000-0000-4000-8000-000000000000",
            })
            .await;
        let BindingReply::Status(body) = reply else {
            panic!("expected status")
        };
        body
    }

    /// A plan that sets the status of the one Alert, as the receipt `change.apply` takes, with the plan itself.
    async fn plan(&self, status: &str) -> (Value, Value) {
        let p = json!({"object":"alert","action":"status","id":"lab-alert","index":INDEX,"status":status});
        let plan = self.call("change.plan", p).await;
        assert_eq!(plan["status"], "OK", "{plan}");
        let receipt = &plan["data"]["plan"];
        let write = json!({"plan":{"id":receipt["id"],"sha256":receipt["sha256"]}});
        (write, plan["data"].clone())
    }

    async fn apply(&self, write: &Value) -> Value {
        self.call("change.apply", write.clone()).await
    }
}

struct Product<'a>(
    &'a mut Fixture,
    &'a mut BufReader<std::process::ChildStdout>,
);

impl Product<'_> {
    fn ask(&mut self, line: &str) -> Value {
        writeln!(self.0 .0.stdin.as_mut().unwrap(), "{line}").unwrap();
        let mut answer = String::new();
        self.1.read_line(&mut answer).unwrap();
        serde_json::from_str(&answer).unwrap()
    }
    /// How many requests to change the Alert the product has received in all.
    fn changes(&mut self) -> u64 {
        self.ask("alert-change-count")["changes"].as_u64().unwrap()
    }
}

/// A write as the operator opens it: from the plan's own words, with the command that runs beside the Core.
fn open(config: &Path, desk: &Desk<'_>, target: &Value, uses: u32) -> Opening {
    let config = crate::Config::load(config).unwrap();
    command(
        &config,
        Request::Open {
            work: &desk.work,
            site: desk.site,
            tenant: TENANT,
            operation: target["operation"].as_str().unwrap(),
            object: target["object"].as_str().unwrap(),
            minutes: 15,
            uses,
        },
    )
    .unwrap();
    let mut all = openings::list(&desk.app.workers.settings.store).unwrap();
    all.pop().unwrap().0
}

fn withdraw(config: &Path, opening: &Opening) {
    let id = opening.id.to_string();
    let config = crate::Config::load(config).unwrap();
    command(&config, Request::Withdraw { id: &id }).unwrap();
}

fn row(app: &crate::Application, request: &Value) -> Option<Origin> {
    origins::list(&app.workers.settings.store)
        .unwrap()
        .into_iter()
        .find(|row| json!(row.request) == *request)
}

fn refused(v: &Value, reason: &str) {
    assert_eq!(v["status"], "WRITE_NOT_ENABLED", "{v}");
    assert_eq!(v["data"]["reason"], reason, "{v}");
    assert_eq!(v["data"]["effect"], "none", "{v}");
}

/// Applies the plan, and does `meanwhile` once the request was let through and before it could leave.
async fn interrupted(desk: &Desk<'_>, plan: &(Value, Value), meanwhile: impl FnOnce()) -> Value {
    let pin = {
        let scope = desk
            .app
            .workers
            .settings
            .works
            .scope(
                &desk.identity.member,
                &desk.identity.connection,
                Some(&desk.work),
            )
            .unwrap();
        let pin = desk.app.workers.pin_native(&scope, desk.site).await;
        pin.unwrap().control.clone()
    };
    // The browser answers one native call at a time, and this one holds its turn.
    let turn = pin.native_scope_gate.lock().await;
    let between = async {
        let started = Instant::now();
        while row(desk.app, &plan.1["request_id"]).is_none() {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "never let through"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        meanwhile();
        drop(turn);
    };
    tokio::join!(desk.apply(&plan.0), between).0
}

pub(super) async fn run(
    app: crate::Application,
    config: &Path,
    sites: [&str; 3],
    fixture: &mut Fixture,
    output: &mut BufReader<std::process::ChildStdout>,
) {
    let mut product = Product(fixture, output);
    let first = first_run(&app, config, [sites[0], sites[1]], &mut product);
    let (kept, spare, sent) = closing(&app, first).await;
    drop(app);
    let app = crate::assemble(
        crate::Config::load(config).unwrap(),
        "127.0.0.1:4000".parse().unwrap(),
    )
    .unwrap();
    let second = after_a_restart(&app, config, sites, &mut product, [&kept, &spare], sent);
    closing(&app, second).await;
}

/// Closes the browsers whatever became of the run.
async fn closing<T>(app: &crate::Application, run: impl std::future::Future<Output = T>) -> T {
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(run).catch_unwind().await;
    assert!(app.workers.close_all().await);
    result.unwrap_or_else(|error| std::panic::resume_unwind(error))
}

const RICK: [&str; 2] = ["fixture-member", "native-fixture"];

/// UAT 2026-12-31 (Native only): a person says the name of a tenant and a Case, and every ID on the way comes from the answers
/// of `execute_operation` alone. No browser tool is called and none of the IDs is written here before it was told.
async fn from_a_name(app: &crate::Application, site: &str) {
    let works = &app.workers.settings.works;
    let work = works.open(RICK[0], RICK[1], "by name").unwrap().id;
    let desk = Desk::opened(app, RICK, &work, site).await;
    let v = desk.ask("work.tenant.current", json!({})).await;
    assert_eq!(v["data"]["bound"], false, "{v}");
    let v = desk
        .ask("work.tenant.lookup", json!({"name":" lab  TENANT-A "}))
        .await;
    // Written differently, it is offered and not taken.
    assert_eq!(v["data"]["match"], "NOT_EXACT", "{v}");
    assert!(v["data"]["tenant"].is_null(), "{v}");
    let name = v["data"]["candidates"][0]["name"].clone();
    let v = desk.ask("work.tenant.lookup", json!({"name":name})).await;
    assert_eq!(v["data"]["match"], "MATCHED", "{v}");
    let tenant = v["data"]["tenant"]["tenant_id"].clone();
    // Looking up chose nothing, and what this account does not see is only not found.
    let v = desk.ask("work.tenant.current", json!({})).await;
    assert_eq!(v["data"]["bound"], false, "{v}");
    let v = desk
        .ask("work.tenant.verify", json!({"tenant_name":"Somebody else"}))
        .await;
    assert_eq!(v["data"]["match"], "NOT_FOUND", "{v}");
    let v = desk
        .ask(
            "work.tenant.verify",
            json!({"selected_tenant_id":"Lab tenant-a"}),
        )
        .await;
    assert_eq!(v["status"], "INVALID_INPUT", "{v}");
    assert!(v.to_string().contains("work.tenant.lookup"), "{v}");
    let v = desk
        .ask("work.tenant.verify", json!({"tenant_name":"Lab tenant-a"}))
        .await;
    assert_eq!(v["status"], "OK", "{v}");
    let v = desk.ask("work.tenant.current", json!({})).await;
    assert_eq!(v["data"]["selected_tenant_id"], tenant, "{v}");
    assert_eq!(v["data"]["name"], "Lab tenant-a", "{v}");
    // The Work keeps that one tenant, whatever else is looked up.
    let v = desk
        .ask("work.tenant.verify", json!({"tenant_name":"Lab tenant-b"}))
        .await;
    assert_ne!(v["status"], "OK", "{v}");

    let with = |mut p: Value| {
        p["selected_tenant_id"] = tenant.clone();
        p
    };
    let v = desk.ask("soc.case.list", with(json!({}))).await;
    assert_eq!(v["status"], "OK", "{v}");
    assert!(v["data"]["observed_at"].is_u64(), "{v}");
    let case = v["data"]["items"][0]["_id"].clone();
    let v = desk
        .ask("soc.case.inventory", with(json!({"id":case})))
        .await;
    assert_eq!(v["status"], "OK", "{v}");
    assert!(v["data"]["completeness_reason"].is_string(), "{v}");
    let alert = &v["data"]["pages"][0]["associated_alerts"][0];
    let v = desk
        .ask(
            "soc.alert.detail",
            with(json!({"id":alert["id"],"index":alert["index"]})),
        )
        .await;
    assert_eq!(v["status"], "OK", "{v}");
    assert_eq!(v["data"]["id"], alert["id"], "{v}");
}

/// Answers the Work that still has an opening when the Core ends, the one whose opening was withdrawn, and how many
/// requests were sent.
async fn first_run(
    app: &crate::Application,
    config: &Path,
    [site, peer_site]: [&str; 2],
    product: &mut Product<'_>,
) -> (String, String, u64) {
    let store = &app.workers.settings.store;
    assert_eq!(product.ask("public-comment mismatch")["ready"], true);
    from_a_name(app, site).await;
    let mine = Desk::new(app, RICK, site).await;
    let beside = Desk::new(app, RICK, site).await;
    let elsewhere = Desk::new(app, ["fixture-member", "another-chat"], site).await;
    let other = Desk::new(app, ["fixture-peer-member", "native-fixture"], peer_site).await;

    // Everybody plans the same change. Nothing is open, and each plan says what would have to be.
    let (a, b, c, d) = tokio::join!(
        mine.plan("Ignored"),
        beside.plan("Ignored"),
        elsewhere.plan("Ignored"),
        other.plan("Ignored")
    );
    let target = a.1["write_target"].clone();
    for plan in [&a, &b, &c, &d] {
        assert_eq!(plan.1["write_enabled"], false);
        assert_eq!(plan.1["write_target"], target);
    }
    assert_eq!(
        target,
        json!({"operation":"alert.status","object":format!("alert:{INDEX}/lab-alert")})
    );
    let v = mine.apply(&a.0).await;
    refused(&v, "write_not_open");
    assert_eq!(v["data"]["write_target"], target, "{v}");

    // It is opened for one Work, while the Core runs and without a word to it. The four ask at the same time.
    let first = open(config, &mine, &target, 1);
    assert_eq!(first.member, "fixture-member");
    assert_eq!(first.connection, "native-fixture");
    let (v, vb, vc, vd) = tokio::join!(
        mine.apply(&a.0),
        beside.apply(&b.0),
        elsewhere.apply(&c.0),
        other.apply(&d.0)
    );
    assert_eq!(v["status"], "OK", "{v}");
    for v in [vb, vc, vd] {
        refused(&v, "write_not_open");
    }
    assert_eq!(product.changes(), 1);
    // The record says who sent it, where it went, and that it is there.
    let kept = row(app, &a.1["request_id"]).unwrap();
    assert_eq!((&*kept.member, &*kept.site), ("fixture-member", site));
    assert_eq!(kept.work, mine.work);
    assert_eq!(kept.object.as_deref(), target["object"].as_str());
    let trail = &kept.trail;
    assert_eq!(trail.connection.as_deref(), Some("native-fixture"));
    assert_eq!(trail.tenant.as_deref(), Some(TENANT));
    assert_eq!(trail.operation.as_deref(), Some("alert.status"));
    assert_eq!(trail.opening, Some(first.id));
    assert_eq!(
        (kept.settled, trail.outcome),
        (true, Some(Outcome::Confirmed))
    );
    assert!(
        trail.asked_ms <= trail.sent_ms
            && trail.sent_ms <= trail.ended_ms
            && trail.sent_ms.is_some()
    );
    // The refused ones were never let through, so there is nothing to look for.
    for plan in [&b, &c, &d] {
        assert!(row(app, &plan.1["request_id"]).is_none());
    }

    // The same plan does not go twice, and the one use is gone.
    let again = mine.apply(&a.0).await;
    assert_eq!(again["status"], "REQUEST_ID_IN_USE", "{again}");
    let next = mine.plan("New").await;
    assert_eq!(next.1["write_enabled"], false);
    refused(&mine.apply(&next.0).await, "write_opening_used");
    assert_eq!(product.changes(), 1);

    // Another operation on the same object, and the same operation on another object, are not what was opened.
    open(
        config,
        &mine,
        &json!({"operation":"alert.tag","object":target["object"]}),
        1,
    );
    open(
        config,
        &mine,
        &json!({"operation":"alert.status","object":format!("alert:{INDEX}/another")}),
        1,
    );
    refused(&mine.apply(&next.0).await, "write_opening_used");
    assert_eq!(product.changes(), 1);

    // Withdrawn while the request waits for its turn in the browser: it does not leave, and nothing holds the object.
    let second = open(config, &mine, &target, 2);
    let next = mine.plan("New").await;
    assert_eq!(next.1["write_enabled"], true);
    let v = interrupted(&mine, &next, || withdraw(config, &second)).await;
    refused(&v, "write_closed_before_sending");
    assert_eq!(product.changes(), 1);
    let gone = row(app, &next.1["request_id"]).unwrap();
    assert_eq!(
        (gone.settled, gone.trail.outcome),
        (true, Some(Outcome::NotSent))
    );
    assert_eq!(gone.trail.sent_ms, None);
    refused(
        &mine.apply(&mine.plan("New").await.0).await,
        "write_opening_withdrawn",
    );

    // Its time runs out in the same place: nothing leaves either.
    let short = |lasts: u64| {
        let txn = store.begin().unwrap();
        let target_binding = reach_gateway::sites::target_in(&txn, "fixture-member", site).unwrap();
        openings::open_in(
            txn,
            &mine.work,
            site,
            TENANT,
            "alert.status",
            target["object"].as_str().unwrap(),
            1,
            lasts,
            now(),
            target_binding,
        )
        .unwrap()
    };
    let next = mine.plan("New").await;
    let brief = short(1_500);
    let v = interrupted(&mine, &next, || {
        while now() < brief.until_ms {
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await;
    refused(&v, "write_closed_before_sending");
    refused(
        &mine.apply(&mine.plan("New").await.0).await,
        "write_opening_expired",
    );
    assert_eq!(product.changes(), 1);

    // Two requests at once for a single use: one is sent.
    let last = open(config, &mine, &target, 1);
    let (one, two) = (mine.plan("New").await, mine.plan("New").await);
    let (v1, v2) = tokio::join!(mine.apply(&one.0), mine.apply(&two.0));
    let (won, lost) = if v1["status"] == "OK" {
        (&v1, &v2)
    } else {
        (&v2, &v1)
    };
    assert_eq!(won["status"], "OK", "{v1} {v2}");
    refused(lost, "write_opening_used");
    assert_eq!(product.changes(), 2);
    assert!(openings::list(store).unwrap().contains(&(last, 1)));

    unknown_outcome(&mine, &beside, config, product).await;

    // The configuration opens the tenant for everybody, and closes it again, with a signal and no restart.
    let configure = |tenants: Value| {
        let mut text: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
        text["native_write_tenants"] = tenants;
        fs::write(config, text.to_string()).unwrap();
        app.workers.reload_native_writes().unwrap()
    };
    assert_eq!(configure(json!([TENANT])).0, 1);
    let plan = beside.plan("Ignored").await;
    assert_eq!(plan.1["write_enabled"], true);
    let v = beside.apply(&plan.0).await;
    assert_eq!(v["status"], "OK", "{v}");
    let kept = row(app, &plan.1["request_id"]).unwrap();
    assert_eq!((kept.work, kept.trail.opening), (beside.work.clone(), None));
    let next = beside.plan("New").await;
    let v = interrupted(&beside, &next, || {
        configure(json!([]));
    })
    .await;
    refused(&v, "write_closed_before_sending");
    refused(&beside.apply(&next.0).await, "write_not_open");
    assert_eq!(product.changes(), 3);

    // What a restart has to keep: an opening that was not used, and one that was withdrawn.
    open(config, &mine, &target, 1);
    let taken = open(config, &beside, &target, 1);
    withdraw(config, &taken);
    (mine.work.clone(), beside.work.clone(), 3)
}

/// A comment was sent and cannot be confirmed. Another Work with an opening of its own does not send a second one, and
/// whoever sent it can ask again after the write was closed.
async fn unknown_outcome(
    mine: &Desk<'_>,
    beside: &Desk<'_>,
    config: &Path,
    product: &mut Product<'_>,
) {
    let comment = |desk: &'static str| (desk, json!({"id":"case-tenant-a"}));
    let mut plans = Vec::new();
    for (desk, (name, case)) in [(mine, comment("mine")), (beside, comment("beside"))] {
        let evidence = desk.call("soc.case.evidence", case).await;
        assert_eq!(evidence["status"], "OK", "{evidence}");
        let pair = |r: &Value| json!({"id":r["id"],"sha256":r["sha256"]});
        let reference = json!({"id":"12345678-1234-4123-8123-123456789aba1797468000000-YWVsbGEtc2VyLWZpeHR1cmU=","index":"aella-ser-fixture"});
        let assessment = json!({"summary":format!("Synthetic observation by {name}"),"verdict":"unknown_inconclusive","confidence":40,
            "key_findings":[{"text":"Observed","evidence":[reference]}],"supporting_evidence":[reference],"mitre_attack":[],
            "investigation_reasoning":"Fixture only","impact_assessment":"Unknown","timeline":[],"related_entities":[],"recommended_actions":[]});
        let analysis = json!({"tenant_id":TENANT,"target":{"kind":"case","id":"case-tenant-a"},"analysis_timestamp_ms":now(),
            "model":"fixture","model_version":"1","assessment":assessment,"alerts":[{"alert":reference,"assessment":assessment}],"proposed_tags":[]});
        let admission = json!({"target":pair(&evidence["data"]["target_receipt"]),
            "sources":[pair(&evidence["data"]["source_receipts"][0])],"analysis":analysis});
        let admitted = desk.call("soc.analysis.admit", admission.clone()).await;
        assert_eq!(admitted["status"], "OK", "{admitted}");
        let replay = desk.call("soc.analysis.admit", admission).await;
        for stage in ["analysis", "review", "handoff"] {
            assert_eq!(pair(&admitted["data"][stage]), pair(&replay["data"][stage]));
        }
        let plan = desk
            .call(
                "soc.case.comment.plan",
                json!({"analysis":pair(&admitted["data"]["analysis"])}),
            )
            .await;
        assert_eq!(plan["status"], "OK", "{plan}");
        assert_eq!(plan["data"]["write_enabled"], false, "{plan}");
        assert_eq!(
            plan["data"]["write_target"],
            json!({"operation":"case.comment","object":"case:case-tenant-a"})
        );
        plans.push((
            json!({"plan":pair(&plan["data"]["plan"])}),
            plan["data"].clone(),
        ));
    }
    let target = plans[0].1["write_target"].clone();
    let (first, second) = (
        open(config, mine, &target, 1),
        open(config, beside, &target, 1),
    );
    let write = "soc.case.comment.write";
    let v = mine.call(write, plans[0].0.clone()).await;
    assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{v}");
    let request = plans[0].1["request_id"].clone();
    let held = beside.call(write, plans[1].0.clone()).await;
    assert_ne!(held["status"], "OK", "{held}");
    assert_eq!(product.ask("case-comment-count")["writes"], 1);
    // What never left gave its use back.
    let used = |opening: &Opening| {
        let all = openings::list(&mine.app.workers.settings.store).unwrap();
        all.iter().find(|(o, _)| o.id == opening.id).unwrap().1
    };
    assert_eq!((used(&first), used(&second)), (1, 0));
    withdraw(config, &first);
    withdraw(config, &second);
    let ask = json!({"request_id":request,"recover_only":true});
    for asked in 1..=2 {
        let v = mine.call(write, ask.clone()).await;
        assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{v}");
        let row = row(mine.app, &request).unwrap();
        assert_eq!(
            (row.settled, row.trail.outcome),
            (false, Some(Outcome::Unknown))
        );
        assert_eq!(row.trail.checks, asked);
        assert!(row.trail.sent_ms.is_some());
    }
    let v = beside.call(write, ask).await;
    assert_eq!(v["status"], "FORBIDDEN", "{v}");
    assert_eq!(product.ask("case-comment-count")["writes"], 1);
}

async fn after_a_restart(
    app: &crate::Application,
    config: &Path,
    [site, _, elsewhere]: [&str; 3],
    product: &mut Product<'_>,
    [mine, beside]: [&str; 2],
    sent: u64,
) {
    let mine = Desk::at(app, RICK, mine, site).await;
    let beside = Desk::at(app, RICK, beside, site).await;
    let plan = mine.plan("New").await;
    assert_eq!(plan.1["write_enabled"], true, "kept over the restart");
    let v = mine.apply(&plan.0).await;
    assert_eq!(v["status"], "OK", "{v}");
    let next = mine.plan("Ignored").await;
    refused(&mine.apply(&next.0).await, "write_opening_used");
    let theirs = beside.plan("Ignored").await;
    refused(&beside.apply(&theirs.0).await, "write_opening_withdrawn");
    assert_eq!(product.changes(), sent + 1);
    // Every request the product has seen is on record as sent, and no other.
    let rows = origins::list(&app.workers.settings.store).unwrap();
    let marked = rows.iter().filter(|row| row.trail.sent_ms.is_some());
    assert_eq!(
        marked.count() as u64,
        sent + 1 + 1,
        "the changes and one comment"
    );
    // Closing the Work ends what was opened for it.
    let last = open(config, &mine, &next.1["write_target"], 1);
    app.workers
        .settings
        .works
        .close(RICK[0], RICK[1], &mine.work)
        .unwrap();
    let v = mine.apply(&next.0).await;
    assert_eq!(v["status"], "NOT_FOUND", "{v}");
    assert_eq!(last.work, mine.work);
    assert_eq!(product.changes(), sent + 1);
    withdrawn_access(app, &beside, elsewhere).await;
}

/// An administrator withdraws the certificate of one application while browsers of two are open: that one ends and does not
/// open again, and the other goes on in the page where it was.
async fn withdrawn_access(app: &crate::Application, stays: &Desk<'_>, elsewhere: &str) {
    let theirs = ["fixture-peer-member", "peer-chat"];
    let ends = Desk::new(app, theirs, elsewhere).await;
    let workers = &app.workers;
    let origin = {
        let live = workers.live.lock().await;
        let entry = live
            .values()
            .find(|entry| entry.site.site_id.to_string() == elsewhere);
        entry.unwrap().site.origin.clone()
    };
    let address = origin.trim_start_matches("https://");
    workers.access().withdraw_in_test(address);
    assert_eq!(workers.end_out_of_policy().await, (1, true));
    assert!(workers
        .pages(theirs[0], &ends.work, elsewhere)
        .await
        .is_none_or(|pages| pages.is_empty()));
    let again = workers
        .open_for_connection(theirs[0], &ends.work, elsewhere)
        .await;
    assert!(!matches!(
        again,
        SiteActivation::Ready | SiteActivation::Login(_)
    ));
    let v = ends.call("work.tenant.verify", json!({})).await;
    assert_ne!(v["status"], "OK", "{v}");
    let v = stays.call("work.tenant.verify", json!({})).await;
    assert_eq!(v["status"], "OK", "{v}");
    assert_eq!(workers.end_out_of_policy().await, (0, true));
}

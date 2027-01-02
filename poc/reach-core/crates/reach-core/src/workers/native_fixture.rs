//! Synthetic Core -> Node Worker -> Chromium fixture, including Work dispatch.
use super::*;
use reach_gateway::{member::hash_invitation, sites::Kind};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
};

mod opened;

fn fixture_scope(workers: &Workers, member: &str) -> reach_lease::work::Scope {
    workers
        .settings
        .works
        .scope(member, "native-fixture", None)
        .unwrap()
}
struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_file(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

// Hosted and native runners may install Node outside /usr/bin. Resolve the
// fixture's executable once so the synthetic DP and Core use the same Node.
fn fixture_executable(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").expect("fixture PATH unavailable");
    fixture_executable_in(name, &path)
        .unwrap_or_else(|| panic!("fixture executable unavailable on PATH: {name}"))
}

fn fixture_executable_in(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter_map(|dir| dir.join(name).canonicalize().ok())
        .find(|candidate| {
            fs::metadata(candidate)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

#[test]
fn fixture_executables_use_path_order_and_skip_non_executable_entries() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let unusable = first.join("node");
    let executable = second.join("node");
    private_file(&unusable, b"not executable");
    fs::write(&executable, b"fixture").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::join_paths([&first, &second]).unwrap();
    assert_eq!(
        fixture_executable_in("node", &path),
        Some(executable.canonicalize().unwrap())
    );
    fs::set_permissions(&unusable, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        fixture_executable_in("node", &path),
        Some(unusable.canonicalize().unwrap())
    );
    assert_eq!(fixture_executable_in("missing", &path), None);
}

// A private copy of the reviewed runtime, with only the fixture's build
// digest substituted in its catalog and evaluator pins. Production config/catalog/code are
// never changed and the copied worker cannot route to an external fixture.
/// The runtime as it is released, for a product whose build it does not know, and the operator's file about that build.
fn unknown_build(poc: &Path, root: &Path, file: &Path, build: &str, origin: &str, stage: &str) {
    for name in ["build_approvals.json", "operation_catalog.json"] {
        fs::copy(
            poc.join("browser").join(name),
            root.join("runtime/browser").join(name),
        )
        .unwrap();
    }
    if stage == "candidate" {
        let builds = json!({"version":1,"builds":[{"label":"Synthetic candidate",
            "build_sha256":format!("{:x}", Sha256::digest(build.as_bytes())),
            "origins":[origin],"stage":"candidate","allow":["alert.read"]}]});
        private_file(file, builds.to_string().as_bytes());
    }
}

fn fixture_runtime(source: &Path, dest: &Path, build: &str) -> PathBuf {
    for dir in [
        "browser",
        "worker-host",
        "worker-protocol",
        "mcp",
        "native-api",
        "cert-verify",
    ] {
        let from = source.join(dir);
        let to = dest.join(dir);
        fs::create_dir_all(&to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = to.join(entry.file_name());
            if entry.file_name() == "node_modules" && path.is_dir() {
                symlink(path, target).unwrap();
            } else if path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("mjs" | "json" | "dat")
                )
                && !entry.file_name().to_string_lossy().ends_with(".test.mjs")
            {
                fs::copy(path, target).unwrap();
            }
        }
    }
    let catalog = dest.join("browser/operation_catalog.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&catalog).unwrap()).unwrap();
    let digest = format!("{:x}", Sha256::digest(build.as_bytes()));
    let approvals = dest.join("browser/build_approvals.json");
    let mut approved: Value = serde_json::from_slice(&fs::read(&approvals).unwrap()).unwrap();
    approved["builds"][0]["build_sha256"] = json!(digest);
    fs::write(approvals, approved.to_string()).unwrap();
    value["build_sha256"] = json!(digest);
    value["ui_build"] = json!(build);
    fs::write(catalog, serde_json::to_vec(&value).unwrap()).unwrap();
    dest.join("worker-host/worker_main.mjs")
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger() {
    run_fixture(Fault::None).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_restart() {
    run_fixture(Fault::Response503).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_worker_loss() {
    run_fixture(Fault::WorkerLoss).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_when_the_person_takes_control(
) {
    run_fixture(Fault::TakeControl).await;
    run_fixture(Fault::BatchTakeControl).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_work_close() {
    run_fixture(Fault::WorkClose).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_cancellation() {
    run_fixture(Fault::Cancellation).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_deadline() {
    run_fixture(Fault::Deadline).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_after_core_loss() {
    run_fixture(Fault::CoreLoss).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_creation_response_lost(
) {
    for ath in [false, true] {
        run_fixture(Fault::CreationResponseLost(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_creation_readback_lost(
) {
    for ath in [false, true] {
        run_fixture(Fault::CreationReadbackLost(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_interruption_worker_loss() {
    for ath in [false, true] {
        run_fixture(Fault::CreationWorkerLoss(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_interruption_cancellation() {
    for ath in [false, true] {
        run_fixture(Fault::CreationCancellation(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_interruption_deadline() {
    for ath in [false, true] {
        run_fixture(Fault::CreationDeadline(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_interruption_core_loss() {
    for ath in [false, true] {
        run_fixture(Fault::CreationCoreLoss(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_competing_accounts() {
    for ath in [false, true] {
        run_fixture(Fault::CreationCompeting(ath)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_compound_query() {
    run_fixture(Fault::CompoundCreation).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_manual_durable_ack_and_lost_response() {
    for lost in [false, true] {
        run_fixture(Fault::ManualDispatch(lost)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_manual_plan_is_read_only() {
    run_fixture(Fault::ManualPlan).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_query_rename() {
    for mode in 0..=2 {
        run_fixture(Fault::QueryRename(mode)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_query_replacement() {
    run_fixture(Fault::QueryReplacement).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_work_tenant_binding() {
    run_fixture(Fault::WorkTenantBinding).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_selected_query_inventory() {
    run_fixture(Fault::SelectedQueries).await;
    run_fixture(Fault::SelectedReportPeriod).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_ath_observation_baseline() {
    run_fixture(Fault::SelectedAthObservation).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_historical_preview_batch() {
    run_fixture(Fault::HistoricalPreviewBatch).await;
    run_fixture(Fault::HistoricalComparison).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_selected_investigation_artifact() {
    run_fixture(Fault::SelectedInvestigation).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_case_evidence_workflow() {
    run_fixture(Fault::CaseEvidence).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_ingestion_configuration_review_fixed() {
    run_fixture(Fault::ConfigReview(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_ingestion_configuration_review_selected() {
    run_fixture(Fault::ConfigReview(true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_receipt_epoch_continuity() {
    run_fixture(Fault::ReceiptEpoch).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_selected_query_review() {
    run_fixture(Fault::SelectedQueryReview).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_selected_ath_leaves() {
    run_fixture(Fault::SelectedAthLeaves).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_ath_lifecycle() {
    run_fixture(Fault::AthLifecycle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_soc_investigation() {
    run_fixture(Fault::SocRead).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_soc_read_on_a_browser_that_no_longer_answers() {
    run_fixture(Fault::SocWedged).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_condition_workflow_resume() {
    run_fixture(Fault::ConditionWorkflow).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_condition_workflow_resume_compound() {
    run_fixture(Fault::CompoundConditionWorkflow).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_condition_workflow_resume_core_loss() {
    for stage in 0..3 {
        run_fixture(Fault::WorkflowCoreLoss(stage)).await;
    }
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_creation_revision_pinned_clone() {
    run_fixture(Fault::DefinitionClone).await;
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger_definition_edit() {
    run_fixture(Fault::DefinitionEdit).await;
}

// Only the parent fixture invokes this isolated test subprocess. It uses
// its own private config, synthetic session and loopback target, never a
// running Reach service. The parent kills its own child after a witnessed PUT or POST.
#[tokio::test]
#[ignore = "child of the private hard-Core-loss fixture only"]
async fn native_core_loss_child() {
    let Some(config) = std::env::var_os("REACH_NATIVE_CORE_LOSS_CONFIG") else {
        return;
    };
    let config = PathBuf::from(config);
    let id = std::env::var("REACH_NATIVE_CORE_LOSS_SITE").unwrap();
    let request =
        Uuid::parse_str(&std::env::var("REACH_NATIVE_CORE_LOSS_REQUEST").unwrap()).unwrap();
    let app = crate::assemble(
        crate::Config::load(&config).unwrap(),
        "127.0.0.1:4000".parse().unwrap(),
    )
    .unwrap();
    let workers = &app.workers;
    let scope = fixture_scope(workers, "fixture-member");
    let member = "fixture-member";
    assert!(matches!(
        workers.open_for_connection(member, &scope.work, &id).await,
        SiteActivation::Ready
    ));
    let page = workers
        .pages(member, &scope.work, &id)
        .await
        .unwrap()
        .remove(0);
    let (worker, _, _, _) = workers.native_route(&scope, &id).await.unwrap();
    let pid = worker.process_id().unwrap();
    let start = reach_supervisor::process_start(pid).unwrap().unwrap();
    let profile = worker.verified_profile().unwrap();
    // The parent uses this identity only for fixture cleanup observation,
    // never as durable application quiescence evidence.
    private_file(
        &config.with_extension("allocation.json"),
        json!({"pid":pid,"start":start,"profile":profile})
            .to_string()
            .as_bytes(),
    );
    let result = match std::env::var("REACH_NATIVE_CORE_LOSS_CREATION").as_deref() {
        Ok("ath") | Ok("query") => {
            let (operation, parameters, _) = fixture_creation(
                std::env::var("REACH_NATIVE_CORE_LOSS_CREATION").unwrap() == "ath",
            );
            workers
                .execute_native_creation(
                    &scope,
                    &id,
                    &page,
                    request,
                    (operation, parameters),
                    fixture_bounds(),
                )
                .await
        }
        Ok("workflow") => {
            let q = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::SavedDefinition("query-1"),
                    fixture_bounds(),
                )
                .await;
            let w = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    fixture_bounds(),
                )
                .await;
            assert_eq!(q["status"], "OK", "{q}");
            assert_eq!(w["status"], "OK", "{w}");
            let parameters = json!({"id":"watcher-1","name":"Fixture ATH","query_id":"query-1",
                "definition_revision":w["data"]["definition_revision"],"query_revision":q["data"]["definition_revision"],
                "interval_minutes":5,"minimum_hits":2,"new_query":{"name":"New fixture query","event_type":"dns"},
                "start":1000,"end":2000});
            workers
                .execute_native_condition_workflow(
                    &scope,
                    &id,
                    &page,
                    request,
                    parameters,
                    fixture_bounds(),
                )
                .await
        }
        Ok("schedule") => {
            workers
                .execute_native_schedule(
                    &scope,
                    &id,
                    &page,
                    request,
                    fixture_params(),
                    fixture_bounds(),
                )
                .await
        }
        _ => panic!("missing fixture effect kind"),
    };
    panic!("child should be killed before effect response: {result}");
}

fn fixture_params() -> Value {
    json!({"id":"watcher-1","name":"Fixture ATH","query_id":"query-1","interval_minutes":8,"minimum_hits":2,"expected_minutes":5})
}

fn fixture_creation(ath: bool) -> (&'static str, Value, &'static str) {
    if ath {
        (
            "ath.definition.create",
            json!({"name":"New fixture ATH","query_id":"query-1","interval_minutes":5,"minimum_hits":2}),
            "watcher-created",
        )
    } else {
        (
            "query.saved.create",
            json!({"name":"New fixture query","event_type":"dns"}),
            "query-created",
        )
    }
}

fn fixture_bounds() -> crate::pages::Bounds {
    crate::pages::Bounds {
        deadline: Instant::now() + Duration::from_secs(50),
        cancellation: tokio_util::sync::CancellationToken::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Response503,
    WorkerLoss,
    WorkClose,
    TakeControl,
    BatchTakeControl,
    Cancellation,
    Deadline,
    CoreLoss,
    CreationResponseLost(bool),
    CreationReadbackLost(bool),
    CreationWorkerLoss(bool),
    CreationCancellation(bool),
    CreationDeadline(bool),
    CreationCoreLoss(bool),
    CreationCompeting(bool),
    CompoundCreation,
    DefinitionEdit,
    DefinitionClone,
    QueryReplacement,
    ConditionWorkflow,
    CompoundConditionWorkflow,
    WorkflowCoreLoss(u8),
    ManualPlan,
    SocRead,
    SocWedged,
    AthLifecycle,
    SelectedQueries,
    SelectedReportPeriod,
    SelectedAthObservation,
    HistoricalPreviewBatch,
    HistoricalComparison,
    WorkTenantBinding,
    PublicSoc(&'static str),
    SelectedInvestigation,
    CaseEvidence,
    ConfigReview(bool),
    ReceiptEpoch,
    SelectedQueryReview,
    SelectedAthLeaves,
    ManualDispatch(bool),
    QueryRename(u8),
}

/// One fixture body drives every kind of native call, and without optimization its frame alone takes most of the 2 MiB a test
/// thread has (measured on 2026-12-24: the calls of the Core below it take 141 KiB). It runs on a thread with room for it.
async fn run_fixture(mode: Fault) {
    let runtime = tokio::runtime::Handle::current();
    let body = std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || runtime.block_on(fixture_body(mode)))
        .unwrap();
    if let Err(panic) = tokio::task::spawn_blocking(|| body.join()).await.unwrap() {
        std::panic::resume_unwind(panic);
    }
}

async fn fixture_body(mode: Fault) {
    let compound_workflow = mode == Fault::CompoundConditionWorkflow;
    let workflow_loss = match mode {
        Fault::WorkflowCoreLoss(stage) => Some(stage),
        _ => None,
    };
    let workflow = mode == Fault::ConditionWorkflow || compound_workflow || workflow_loss.is_some();
    let compound = mode == Fault::CompoundCreation;
    let replace = mode == Fault::QueryReplacement;
    let edit = mode == Fault::DefinitionEdit || replace;
    let clone = mode == Fault::DefinitionClone;
    let rename = matches!(mode, Fault::QueryRename(_));
    let manual_dispatch = matches!(mode, Fault::ManualDispatch(_));
    let manual_lost = mode == Fault::ManualDispatch(true);
    let manual = mode == Fault::ManualPlan || manual_dispatch;
    let soc = matches!(mode, Fault::SocRead | Fault::SocWedged);
    let lifecycle = mode == Fault::AthLifecycle;
    let historical_batch = mode == Fault::HistoricalPreviewBatch;
    let historical_comparison = mode == Fault::HistoricalComparison;
    let receipt_epoch = mode == Fault::ReceiptEpoch;
    let case_evidence = mode == Fault::CaseEvidence;
    let config_review = matches!(mode, Fault::ConfigReview(_));
    let selected_config = mode == Fault::ConfigReview(true);
    let public_soc = matches!(mode, Fault::PublicSoc(_));
    let investigation = mode == Fault::SelectedInvestigation || receipt_epoch || public_soc;
    let selected_leaves = mode == Fault::SelectedAthLeaves;
    let review = mode == Fault::SelectedQueryReview || selected_leaves;
    let work_tenant = mode == Fault::WorkTenantBinding;
    let ath_observation = mode == Fault::SelectedAthObservation;
    let report_period = mode == Fault::SelectedReportPeriod;
    let selected = mode == Fault::SelectedQueries
        || report_period
        || ath_observation
        || investigation
        || review
        || work_tenant
        || case_evidence
        || selected_config;
    let take_control = matches!(mode, Fault::TakeControl | Fault::BatchTakeControl);
    let fault = mode != Fault::None
        && !take_control
        && !soc
        && !lifecycle
        && !historical_batch
        && !historical_comparison
        && !config_review
        && !selected
        && !compound
        && !edit
        && !clone
        && !manual
        && !rename
        && !workflow;
    let creation = match mode {
        Fault::CreationResponseLost(ath)
        | Fault::CreationReadbackLost(ath)
        | Fault::CreationWorkerLoss(ath)
        | Fault::CreationCancellation(ath)
        | Fault::CreationDeadline(ath)
        | Fault::CreationCoreLoss(ath)
        | Fault::CreationCompeting(ath) => Some(ath),
        _ => None,
    };
    let creation_receipt = matches!(mode, Fault::CreationReadbackLost(_));
    let competing = matches!(mode, Fault::CreationCompeting(_));
    let mode = match mode {
        Fault::CreationWorkerLoss(_) => Fault::WorkerLoss,
        Fault::CreationCancellation(_) => Fault::Cancellation,
        Fault::CreationDeadline(_) => Fault::Deadline,
        Fault::CreationCoreLoss(_) => Fault::CoreLoss,
        mode => mode,
    };
    let count_command: &[u8] = if workflow_loss.is_some() {
        b"preview-count\n"
    } else if creation.is_some() {
        b"creation-count\n"
    } else {
        b"count\n"
    };
    let valid_count = if let Some(stage) = workflow_loss {
        match stage {
            0 => "creationWrites",
            1 => "previewRequests",
            _ => "writes",
        }
    } else if creation.is_some() {
        "validCreations"
    } else {
        "validWrites"
    };
    let worker_loss = mode == Fault::WorkerLoss;
    let work_close = mode == Fault::WorkClose;
    let held = worker_loss
        || work_close
        || matches!(
            mode,
            Fault::Cancellation | Fault::Deadline | Fault::CoreLoss
        );
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    let poc = project.join("../../..").canonicalize().unwrap();
    let node = fixture_executable("node");
    let openssl = fixture_executable("openssl");
    let mut fixture = Fixture(
        Command::new(&node)
            .arg(project.join("tests/support/native_dp.mjs"))
            .args(review.then_some("--selected-query-review"))
            .args(investigation.then_some("--selected-soc-composite"))
            .args(case_evidence.then_some("--case-evidence"))
            .args(report_period.then_some("--report-period"))
            .args(config_review.then_some("--config-review"))
            .args(workflow_loss.map(|stage| match stage {
                0 => "--workflow-hold-create",
                1 => "--workflow-hold-preview",
                _ => "--workflow-hold-replace",
            }))
            .args(if soc {
                Some("--soc-read")
            } else if selected {
                Some("--selected-query-read")
            } else if workflow {
                Some("--condition-workflow")
            } else if rename {
                Some(match mode {
                    Fault::QueryRename(1) => "--rename-lost",
                    Fault::QueryRename(2) => "--rename-drift",
                    _ => "--rename-ok",
                })
            } else if manual {
                Some(if manual_lost {
                    "--manual-lost"
                } else if manual_dispatch {
                    "--manual-dispatch"
                } else {
                    "--manual-plan"
                })
            } else if edit {
                Some(if replace {
                    "--query-replacement"
                } else {
                    "--definition-edit"
                })
            } else if creation.is_some() {
                Some(if competing {
                    "--creation-competing"
                } else if held {
                    "--hold-creation-post-commit"
                } else if creation_receipt {
                    "--creation-readback-lost"
                } else {
                    "--creation-response-lost"
                })
            } else if take_control {
                Some("--hold-until-released")
            } else if held {
                Some("--hold-post-commit")
            } else {
                fault.then_some("--post-commit-503")
            })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(fixture.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let target: Value = serde_json::from_str(&line).expect("fixture did not start");
    let port = target["port"].as_u64().unwrap();
    let origin = format!("https://127.0.0.1:{port}");
    let root = tempfile::tempdir().unwrap();
    let worker = fixture_runtime(
        &poc,
        &root.path().join("runtime"),
        target["build"].as_str().unwrap(),
    );
    if compound || compound_workflow || review {
        fs::copy(
            project.join("tests/support/query_creation_profiles.json"),
            root.path()
                .join("runtime/native-api/query_creation_profiles.json"),
        )
        .unwrap();
    }
    // Two runs start with a build the release does not know, one of them as a candidate of the operator.
    let builds_file = root.path().join("builds.json");
    if let Fault::PublicSoc(stage @ ("unapproved" | "candidate")) = mode {
        let build = target["build"].as_str().unwrap();
        unknown_build(&poc, root.path(), &builds_file, build, &origin, stage);
    }
    let key_file = root.path().join("key");
    let pin_file = root.path().join("pin");
    let roster = root.path().join("members");
    private_file(&key_file, &[42; 32]);
    private_file(&pin_file, target["pin"].as_str().unwrap().as_bytes());
    let mut members = vec![
        json!({"id":"fixture-member","code_hash":hash_invitation("fixture-invitation-for-native-worker").unwrap()}),
    ];
    if competing || public_soc {
        members.push(json!({"id":"fixture-peer-member","code_hash":hash_invitation("fixture-invitation-for-native-peer").unwrap()}));
    }
    private_file(&roster, json!(members).to_string().as_bytes());
    let config = root.path().join("config.json");
    fs::write(&config, json!({
        "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":root.path().join("state"),
        "state_key_file":key_file,"members_file":roster,"node":node,"openssl":openssl,
        "worker_script":worker,"native_reads":true,"native_dormant":!public_soc,"native_builds_file":builds_file,"native_change_actions":crate::native::CHANGE_ACTIONS,"native_write_tenants":(if public_soc && !matches!(mode,Fault::PublicSoc("disabled"|"opened")) {vec!["tenant-a"]}else{vec![]}),
        "network":{"allow_cidrs":["127.0.0.0/30"],"allow_hosts":["127.0.0.1","127.0.0.2"],"approved_pins":[{"address":format!("127.0.0.1:{port}"),"pin_file":pin_file},{"address":format!("127.0.0.2:{port}"),"pin_file":pin_file}]}
    }).to_string()).unwrap();
    let app = crate::assemble(
        crate::Config::load(&config).unwrap(),
        "127.0.0.1:4000".parse().unwrap(),
    )
    .unwrap();
    let workers = &app.workers;
    let scope = if work_close {
        reach_lease::work::Scope::from(
            &workers
                .settings
                .works
                .open("fixture-member", "native-fixture", "closing-effect")
                .unwrap(),
        )
    } else {
        fixture_scope(workers, "fixture-member")
    };
    let site = Site {
        site_id: Uuid::new_v4(),
        alias: "Synthetic DP".into(),
        origin,
        kind: Kind::Dp,
        account: Some("fixture".into()),
        created: "".into(),
        updated: "".into(),
    };
    let member = "fixture-member";
    let id = site.site_id.to_string();
    workers
        .settings
        .registry
        .add(member, vec![site.clone()])
        .unwrap();
    let key =
        reach_state::native_intent::NativeIntentKey::from_state_key(&workers.settings.state_key);
    if mode != Fault::PublicSoc("unprovisioned") {
        key.provision_new(&workers.settings.store).unwrap();
    }
    assert!(persist(&workers.settings.store,&workers.settings.state_key,member,&site,json!({
        "state":{"cookies":[{"name":"fixture_session","value":"valid","domain":"127.0.0.1","path":"/",
            "expires":-1,"httpOnly":true,"secure":true,"sameSite":"Strict"}],"origins":if work_tenant {json!([{"origin":site.origin,"localStorage":[{"name":"selectedTenant","value":"tenant-a"}]}])} else {json!([])}},"sessionExpiresAt":null
    })).unwrap());
    let peer = if competing {
        let peer = Site {
            site_id: Uuid::new_v4(),
            alias: "Synthetic peer DP".into(),
            account: Some("fixture-peer".into()),
            ..site.clone()
        };
        workers
            .settings
            .registry
            .add("fixture-peer-member", vec![peer.clone()])
            .unwrap();
        assert!(persist(&workers.settings.store, &workers.settings.state_key, "fixture-peer-member", &peer, json!({
            "state":{"cookies":[{"name":"fixture_session","value":"valid-peer","domain":"127.0.0.1","path":"/",
              "expires":-1,"httpOnly":true,"secure":true,"sameSite":"Strict"}],"origins":[]},"sessionExpiresAt":null
        })).unwrap());
        Some(peer)
    } else {
        None
    };
    let request = Uuid::new_v4();
    let bounds = fixture_bounds;
    if mode == Fault::CoreLoss || workflow_loss.is_some() {
        // Release the parent instance lock before the independent child Core.
        drop(app);
        let mut child = Fixture(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "workers::native_fixture::native_core_loss_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("REACH_NATIVE_CORE_LOSS_CONFIG", &config)
                .env("REACH_NATIVE_CORE_LOSS_SITE", &id)
                .env("REACH_NATIVE_CORE_LOSS_REQUEST", request.to_string())
                .env(
                    "REACH_NATIVE_CORE_LOSS_CREATION",
                    if workflow_loss.is_some() {
                        "workflow"
                    } else {
                        match creation {
                            Some(true) => "ath",
                            Some(false) => "query",
                            None => "schedule",
                        }
                    },
                )
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline =
            Instant::now() + Duration::from_secs(if workflow_loss.is_some() { 45 } else { 15 });
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child exited before commit"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(count_command)
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            if serde_json::from_str::<Value>(&line).unwrap()[valid_count] == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "fixture did not commit");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let identity: Value =
            serde_json::from_slice(&fs::read(config.with_extension("allocation.json")).unwrap())
                .unwrap();
        let pid = identity["pid"].as_u64().unwrap() as u32;
        let start = identity["start"].as_str().unwrap();
        let profile = PathBuf::from(identity["profile"].as_str().unwrap());
        assert_eq!(
            reach_supervisor::process_start(pid).unwrap().as_deref(),
            Some(start)
        );
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
        // EOF retires the Worker; the killed Core cannot remove its outer
        // profile. Cleanup is restricted to this fixture's verified identity
        // and directory. Neither observation is application recovery proof.
        let live = || {
            if reach_supervisor::process_start(pid).unwrap().as_deref() != Some(start) {
                return false;
            }
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            !stat
                .rsplit_once(')')
                .is_some_and(|(_, tail)| matches!(tail.split_whitespace().next(), Some("Z" | "X")))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while live() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!live(), "isolated Worker did not exit after Core wire loss");
        if profile.exists() {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(profile.parent(), Some(Path::new("/dev/shm")));
            assert!(reach_supervisor::is_worker_profile_name(
                profile.file_name().unwrap().to_str().unwrap()
            ));
            let info = fs::symlink_metadata(&profile).unwrap();
            assert!(info.is_dir());
            assert_eq!(info.uid(), reach_supervisor::current_uid());
            assert_eq!(
                fs::read_to_string(profile.join(reach_supervisor::OWNER_MARKER)).unwrap(),
                format!("{pid} {start}\n")
            );
            assert!(
                fs::symlink_metadata(profile.join(reach_supervisor::WORKER_MARKER))
                    .unwrap()
                    .is_file()
            );
            eprintln!("fixture-owned outer profile survived Core loss; cleaning exact verified profile {}",profile.display());
            reach_supervisor::system_reap(&profile).unwrap();
            fs::remove_dir_all(&profile).unwrap();
        }
        fixture
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"healthy\n")
            .unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"healthy":true})
        );
        let app = crate::assemble(
            crate::Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
        let workers = &app.workers;
        let scope = fixture_scope(workers, "fixture-member");
        let result = async {
            assert!(matches!(
                workers.open_for_connection(member, &scope.work, &id).await,
                SiteActivation::Ready
            ));
            let page = workers
                .pages(member, &scope.work, &id)
                .await
                .unwrap()
                .remove(0);
            if let Some(stage) = workflow_loss {
                let (_, _, lease, _) = workers.native_route(&scope, &id).await.unwrap();
                let checkpoint = workers
                    .settings
                    .leases
                    .scoped_native_ledger(
                        &lease,
                        &workers.settings.works,
                        &fixture_scope(workers, &lease.member),
                    )
                    .unwrap()
                    .recover_native_workflow(&key, request)
                    .unwrap()
                    .unwrap();
                assert_eq!(checkpoint.sequence, if stage == 2 { 1 } else { 0 });
                let pending = workers.discover_native_pending(&scope, &id).await.unwrap();
                if stage == 1 {
                    assert!(pending.is_empty());
                } else {
                    assert_eq!(pending.len(), 1);
                    assert_eq!(
                        pending[0].request,
                        if stage == 0 {
                            checkpoint.create
                        } else {
                            checkpoint.replace
                        }
                    );
                    assert!(pending[0].dispatched && !pending[0].quiesced);
                }
                let result = workers
                    .execute_native_condition_workflow(
                        &scope,
                        &id,
                        &page,
                        request,
                        Value::Null,
                        bounds(),
                    )
                    .await;
                assert_eq!(
                    result["status"],
                    if stage == 1 { "VERIFIED" } else { "PENDING" },
                    "{result}"
                );
                let replay = workers
                    .execute_native_condition_workflow(
                        &scope,
                        &id,
                        &page,
                        request,
                        Value::Null,
                        bounds(),
                    )
                    .await;
                assert_eq!(replay, result);
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"preview-count\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    match stage {
                        0 =>
                            json!({"previewRequests":0,"validPreviews":0,"manualWrites":0,"writes":0,"creationWrites":1}),
                        1 =>
                            json!({"previewRequests":2,"validPreviews":1,"manualWrites":0,"writes":1,"creationWrites":1}),
                        _ =>
                            json!({"previewRequests":1,"validPreviews":1,"manualWrites":0,"writes":1,"creationWrites":1}),
                    }
                );
                return;
            }
            let pending = workers.discover_native_pending(&scope, &id).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].request, request);
            assert!(pending[0].dispatched && !pending[0].quiesced);
            if let Some(ath) = creation {
                let (operation, parameters, _) = fixture_creation(ath);
                let (_, _, lease, _) = workers.native_route(&scope, &id).await.unwrap();
                let recovered = workers
                    .settings
                    .leases
                    .scoped_native_ledger(
                        &lease,
                        &workers.settings.works,
                        &fixture_scope(workers, &lease.member),
                    )
                    .unwrap()
                    .recover_native(&key, request)
                    .unwrap()
                    .unwrap();
                assert!(recovered.assigned_id.is_none());
                assert_eq!(
                    workers
                        .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                        .await["status"],
                    "PENDING"
                );
                assert_eq!(
                    workers
                        .execute_native_creation(
                            &scope,
                            &id,
                            &page,
                            request,
                            (operation, parameters.clone()),
                            bounds()
                        )
                        .await["status"],
                    "PENDING"
                );
                let other = workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        Uuid::new_v4(),
                        (operation, parameters),
                        bounds(),
                    )
                    .await;
                assert!(
                    matches!(other["status"].as_str(), Some("CONFLICT" | "TARGET_BUSY")),
                    "{other}"
                );
                assert!(workers
                    .native_schedule_receipt(&scope, &id, request)
                    .await
                    .is_none());
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(count_command)
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"creationWrites":1,"validCreations":1})
                );
                return;
            }
            assert_eq!(
                workers
                    .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                    .await["status"],
                "PENDING"
            );
            assert_eq!(
                workers
                    .execute_native_schedule(
                        &scope,
                        &id,
                        &page,
                        request,
                        fixture_params(),
                        bounds()
                    )
                    .await["status"],
                "PENDING"
            );
            let mut next = fixture_params();
            next["expected_minutes"] = json!(8);
            next["interval_minutes"] = json!(10);
            assert_eq!(
                workers
                    .execute_native_schedule(&scope, &id, &page, Uuid::new_v4(), next, bounds())
                    .await["status"],
                "TARGET_BUSY"
            );
            assert!(workers
                .native_schedule_receipt(&scope, &id, request)
                .await
                .is_none());
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":1,"validWrites":1,"minutes":8})
            );
        };
        use futures_util::FutureExt;
        let result = std::panic::AssertUnwindSafe(result).catch_unwind().await;
        assert!(workers.close_all().await);
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
        return;
    }
    if mode == Fault::PublicSoc("opened") {
        // The other person has the same product on their own list, signed in there as the same product user.
        let theirs = Site {
            site_id: Uuid::new_v4(),
            ..site.clone()
        };
        let settings = &workers.settings;
        let owner = "fixture-peer-member";
        settings.registry.add(owner, vec![theirs.clone()]).unwrap();
        assert!(persist(&settings.store, &settings.state_key, owner, &theirs, json!({
            "state":{"cookies":[{"name":"fixture_session","value":"valid","domain":"127.0.0.1","path":"/",
              "expires":-1,"httpOnly":true,"secure":true,"sameSite":"Strict"}],"origins":[]},"sessionExpiresAt":null
        })).unwrap());
        // And once more at another address, where it can be told apart by what may be opened.
        let elsewhere = Site {
            site_id: Uuid::new_v4(),
            alias: "Synthetic DP elsewhere".into(),
            origin: site.origin.replace("127.0.0.1", "127.0.0.2"),
            ..site.clone()
        };
        settings
            .registry
            .add(owner, vec![elsewhere.clone()])
            .unwrap();
        assert!(persist(&settings.store, &settings.state_key, owner, &elsewhere, json!({
            "state":{"cookies":[{"name":"fixture_session","value":"valid","domain":"127.0.0.2","path":"/",
              "expires":-1,"httpOnly":true,"secure":true,"sameSite":"Strict"}],"origins":[]},"sessionExpiresAt":null
        })).unwrap());
        let their_id = theirs.site_id.to_string();
        let elsewhere_id = elsewhere.site_id.to_string();
        let sites = [id.as_str(), their_id.as_str(), elsewhere_id.as_str()];
        return Box::pin(opened::run(app, &config, sites, &mut fixture, &mut output)).await;
    }
    let result = async {
        assert!(
            workers
                .settings
                .registry
                .prepare(site.kind, site.origin.clone())
                .await
                .is_ok(),
            "fixture TLS target must validate"
        );
        match workers.open_for_connection(member, &scope.work, &id).await {
            SiteActivation::Ready => {}
            SiteActivation::Login(_) => panic!("fixture login was not restored"),
            SiteActivation::SiteUnavailable => panic!("fixture worker site unavailable"),
            SiteActivation::ViewerUnavailable => panic!("fixture worker viewer unavailable"),
            SiteActivation::OutcomeUnknown => panic!("fixture worker outcome unknown"),
            SiteActivation::LimitExceeded => panic!("fixture worker limit exceeded"),
            _ => panic!("fixture worker activation refused"),
        }
        let page = workers
            .pages(member, &scope.work, &id)
            .await
            .unwrap()
            .remove(0);
        if let Fault::PublicSoc(variant) = mode {
            Box::pin(public_fixture(
                &app,
                &scope,
                &id,
                &page,
                variant,
                &config,
                &mut fixture,
                &mut output,
            ))
            .await;
            return;
        }
        // Independent explicit native roster proof on two work allocations.
        // The saved browser sign-in is identical but does not confer proof.
        let selected_peer = if selected {
            let peer = reach_lease::work::Scope::from(
                &workers
                    .settings
                    .works
                    .open(member, "native-fixture-peer", "isolated-native")
                    .unwrap(),
            );
            assert!(matches!(
                workers.open_for_connection(member, &peer.work, &id).await,
                SiteActivation::Ready
            ));
            let peer_page = workers
                .pages(member, &peer.work, &id)
                .await
                .unwrap()
                .remove(0);
            assert_ne!(page, peer_page);
            use crate::native::AthRead;
            for (w, p, t) in [
                (&scope, page.as_str(), "tenant-a"),
                (&peer, peer_page.as_str(), "tenant-b"),
            ] {
                if work_tenant {
                    let observed = workers
                        .page_call(
                            member,
                            &w.work,
                            &id,
                            PageCall {
                                operation: "observe".into(),
                                page: p.into(),
                                input: json!({"view":"overview"}),
                                deadline_ms: 15_000,
                                cancellation: tokio_util::sync::CancellationToken::new(),
                            },
                        )
                        .await;
                    assert!(
                        matches!(&observed,PageOutcome::Done{body,..} if body["status"]=="OK" && body.to_string().contains("Inherited UI tenant: tenant-a")),
                        "saved UI selection must be actually restored: {observed:?}"
                    );
                }
                assert_eq!(
                    workers
                        .read_native_ath(w, &id, p, AthRead::SelectedQueries(t), bounds())
                        .await["status"],
                    "FORBIDDEN"
                );
                assert_eq!(
                    workers
                        .verify_native_tenant(w, &id, p, "missing", bounds())
                        .await["status"],
                    "NOT_OBSERVED"
                );
                assert_eq!(
                    workers.verify_native_tenant(w, &id, p, t, bounds()).await["status"],
                    "OK"
                );
            }
            assert_eq!(
                workers
                    .verify_native_tenant(&scope, &id, &page, "tenant-b", bounds())
                    .await["status"],
                "FORBIDDEN"
            );
            assert_eq!(
                workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::SelectedQueries("tenant-b"),
                        bounds()
                    )
                    .await["status"],
                "FORBIDDEN"
            );
            assert_eq!(
                workers
                    .read_native_ath(
                        &peer,
                        &id,
                        &peer_page,
                        AthRead::SelectedQueries("tenant-a"),
                        bounds()
                    )
                    .await["status"],
                "FORBIDDEN"
            );
            assert_eq!(
                workers
                    .read_native_ath(&scope, &id, &page, AthRead::SavedQueries, bounds())
                    .await["status"],
                "FORBIDDEN"
            );
            Some((peer, peer_page))
        } else {
            None
        };
        let for_tenant = |tenant: &str| {
            if tenant == "tenant-b" {
                let (peer, p) = selected_peer.as_ref().expect("selected fixture");
                (peer, p.as_str())
            } else {
                (&scope, page.as_str())
            }
        };
        if config_review {
            use crate::native::{ConfigKind, ConfigReview, ConfigTarget};
            let observations = if selected_config {
                vec![(
                    ConfigKind::Receiver,
                    "r1",
                    workers
                        .native_receiver_config_revision(
                            &scope,
                            &id,
                            &page,
                            "r1",
                            "tenant-a",
                            bounds(),
                        )
                        .await,
                )]
            } else {
                vec![
                    (
                        ConfigKind::SensorProfile,
                        "profile-1",
                        workers
                            .native_sensor_config_revision(
                                &scope,
                                &id,
                                &page,
                                "profile-1",
                                bounds(),
                            )
                            .await,
                    ),
                    (
                        ConfigKind::Connector,
                        "c1",
                        workers
                            .native_connector_config_revision(&scope, &id, &page, "c1", bounds())
                            .await,
                    ),
                    (
                        ConfigKind::LogSource,
                        "log-1",
                        workers
                            .native_log_source_revision(&scope, &id, &page, "log-1", bounds())
                            .await,
                    ),
                ]
            };
            for (_, _, v) in &observations {
                assert_eq!(v["status"], "OK", "{v}");
            }
            let targets = observations
                .iter()
                .map(|(kind, id, v)| ConfigTarget {
                    kind: *kind,
                    id,
                    expected_revision: v["data"]["definition_revision"].as_str().unwrap(),
                })
                .collect::<Vec<_>>();
            let first = &observations[0].2["data"];
            let review = ConfigReview {
                tenant: if selected_config {
                    "tenant-a"
                } else {
                    "tenant-fixture"
                },
                organization: "org-fixture",
                build_revision: first["build_revision"].as_str().unwrap(),
                selected: selected_config,
                targets: &targets,
            };
            for (mode, expected) in [
                ("normal", "OK"),
                ("drift", "OK"),
                ("missing", "OK"),
                ("foreign", "FORBIDDEN"),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "config-review-mode {mode}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":mode})
                );
                let v = workers
                    .native_ingestion_configuration_review(&scope, &id, &page, &review, bounds())
                    .await;
                assert_eq!(v["status"], expected, "{mode}: {v}");
                if expected == "OK" {
                    let d = &v["data"];
                    let n = targets.len();
                    assert_eq!(d["requested_count"], n);
                    assert_eq!(d["matched_count"], if mode == "normal" { n } else { n - 1 });
                    assert_eq!(d["drifted_count"], usize::from(mode == "drift"));
                    assert_eq!(d["not_observed_count"], usize::from(mode == "missing"));
                    assert_eq!(d["scope_observed"], mode != "missing" || !selected_config);
                    assert_eq!(
                        d["configuration_readback"],
                        if mode == "normal" {
                            "ALL_REQUESTED_MATCHED"
                        } else {
                            "NOT_ALL_REQUESTED_MATCHED"
                        }
                    );
                    assert_eq!(d["propagation"], "NOT_VERIFIED");
                    assert_eq!(d["ingestion"], "NOT_VERIFIED");
                    assert_eq!(d["effect"], "none");
                    assert_eq!(v["work_session"], scope.work);
                    assert!(!v.to_string().contains("example.invalid"));
                } else {
                    assert_eq!(v, json!({"status":"FORBIDDEN"}));
                }
                writeln!(fixture.0.stdin.as_mut().unwrap(), "config-review-count").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                let counts: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(counts["effects"], 0);
                eprintln!("CONFIG_REVIEW selected={selected_config} {mode}: {expected} {counts}");
            }
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "config-review-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let duplicate = [targets[0], targets[0]];
            let invalid = ConfigReview {
                targets: &duplicate,
                ..review
            };
            assert_eq!(
                workers
                    .native_ingestion_configuration_review(&scope, &id, &page, &invalid, bounds())
                    .await,
                json!({"status":"INVALID_INPUT"})
            );
            let mixed = [ConfigTarget {
                kind: if selected_config {
                    ConfigKind::Connector
                } else {
                    ConfigKind::Receiver
                },
                ..targets[0]
            }];
            let invalid = ConfigReview {
                targets: &mixed,
                ..review
            };
            assert_eq!(
                workers
                    .native_ingestion_configuration_review(&scope, &id, &page, &invalid, bounds())
                    .await,
                json!({"status":"INVALID_INPUT"})
            );
            let bad = ConfigReview {
                build_revision: &"0".repeat(64),
                ..review
            };
            assert_eq!(
                workers
                    .native_ingestion_configuration_review(&scope, &id, &page, &bad, bounds())
                    .await,
                json!({"status":"REVISION_CHANGED"})
            );
            if let Some((peer, peer_page)) = &selected_peer {
                assert_eq!(
                    workers
                        .native_ingestion_configuration_review(
                            peer,
                            &id,
                            peer_page,
                            &review,
                            bounds()
                        )
                        .await,
                    json!({"status":"FORBIDDEN"})
                );
            }

            if !selected_config {
                let evidence = json!({"tenant_id":review.tenant,"organization_id":review.organization,
                    "build_revision":review.build_revision,"sensor_id":"sensor-1","profile_id":"profile-1",
                    "source":"fixture-source","parser":"AIX","event_type":"fixture-event","start":100000,"end":200000});
                for (mode, status, assignment, normalized, errors, queries) in [
                    (
                        "normal",
                        "OK",
                        "SAVED_AND_ASSIGNED",
                        "normalized_match",
                        "not_observed",
                        2,
                    ),
                    (
                        "ingestion-empty",
                        "OK",
                        "SAVED_AND_ASSIGNED",
                        "not_observed",
                        "not_observed",
                        2,
                    ),
                    (
                        "ingestion-error",
                        "OK",
                        "SAVED_AND_ASSIGNED",
                        "normalized_match",
                        "parser_error",
                        2,
                    ),
                    (
                        "assignment-mismatch",
                        "OK",
                        "ASSIGNMENT_MISMATCH",
                        "normalized_match",
                        "not_observed",
                        2,
                    ),
                    ("drift", "OK", "", "", "", 0),
                    ("assignment-drift", "REVISION_CHANGED", "", "", "", 2),
                    ("post-ingestion-drift", "REVISION_CHANGED", "", "", "", 2),
                    ("ingestion-foreign", "UPSTREAM_ERROR", "", "", "", 1),
                    ("ingestion-auth", "AUTH_REQUIRED", "", "", "", 1),
                ] {
                    writeln!(
                        fixture.0.stdin.as_mut().unwrap(),
                        "config-review-mode {mode}"
                    )
                    .unwrap();
                    line.clear();
                    output.read_line(&mut line).unwrap();
                    assert_eq!(
                        serde_json::from_str::<Value>(&line).unwrap(),
                        json!({"mode":mode})
                    );
                    let v = workers
                        .native_ingestion_install_review(
                            &scope,
                            &id,
                            &page,
                            &review,
                            evidence.clone(),
                            bounds(),
                        )
                        .await;
                    assert_eq!(v["status"], status, "{mode}: {v}");
                    if status == "OK" {
                        let d = &v["data"];
                        assert_eq!(d["propagation"], "NOT_VERIFIED");
                        assert_eq!(d["effect"], "none");
                        if mode == "drift" {
                            assert_eq!(d["installation"], "CONFIGURATION_MISMATCH");
                            assert_eq!(d["ingestion"], "NOT_RUN");
                        } else {
                            assert_eq!(d["installation"], "OBSERVATIONS_COLLECTED");
                            assert_eq!(d["runtime_observation"]["assignment"], assignment);
                            assert_eq!(
                                d["runtime_observation"]["normalized"]["sample"],
                                normalized
                            );
                            assert_eq!(d["runtime_observation"]["parser_errors"]["sample"], errors);
                            assert_eq!(d["causality"], "unverified");
                        }
                        assert!(!v.to_string().contains("synthetic parse error"));
                    } else {
                        assert_eq!(v, json!({"status":status}));
                    }
                    writeln!(fixture.0.stdin.as_mut().unwrap(), "config-review-count").unwrap();
                    line.clear();
                    output.read_line(&mut line).unwrap();
                    let c: Value = serde_json::from_str(&line).unwrap();
                    assert_eq!(c["effects"], 0);
                    assert_eq!(c["queries"], queries);
                    eprintln!("INSTALL_REVIEW {mode}: {status} {c}");
                }
            }
            return;
        }
        if work_tenant {
            use crate::native::AthRead;
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            let (one, two) = tokio::join!(
                workers.read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::SelectedQueries("tenant-a"),
                    bounds()
                ),
                workers.read_native_ath(
                    peer,
                    &id,
                    peer_page,
                    AthRead::SelectedQueries("tenant-b"),
                    bounds()
                )
            );
            assert_eq!(one["status"], "OK", "{one}");
            assert_eq!(two["status"], "OK", "{two}");
            assert_eq!(one["data"]["selected_tenant_id"], "tenant-a");
            assert_eq!(two["data"]["selected_tenant_id"], "tenant-b");
            assert!(workers.close_work_site(member, &peer.work, &id).await);
            assert!(matches!(
                workers.open_for_connection(member, &peer.work, &id).await,
                SiteActivation::Ready
            ));
            let replacement = workers
                .pages(member, &peer.work, &id)
                .await
                .unwrap()
                .remove(0);
            assert_ne!(replacement, *peer_page);
            assert_eq!(
                workers
                    .read_native_ath(
                        peer,
                        &id,
                        &replacement,
                        AthRead::SelectedQueries("tenant-b"),
                        bounds()
                    )
                    .await["status"],
                "FORBIDDEN"
            );
            assert_eq!(
                workers
                    .verify_native_tenant(peer, &id, &replacement, "tenant-b", bounds())
                    .await["status"],
                "OK"
            );
            assert_eq!(
                workers
                    .read_native_ath(
                        peer,
                        &id,
                        &replacement,
                        AthRead::SelectedQueries("tenant-b"),
                        bounds()
                    )
                    .await["status"],
                "OK"
            );
            workers
                .settings
                .works
                .close(member, "native-fixture-peer", &peer.work)
                .unwrap();
            assert!(workers.close_work(member, &peer.work).await);
            let ended = workers
                .read_native_ath(
                    peer,
                    &id,
                    &replacement,
                    AthRead::SelectedQueries("tenant-b"),
                    bounds(),
                )
                .await;
            assert_eq!(ended["status"], "OUTCOME_UNKNOWN");
            assert_eq!(ended["data"]["reason"], "work_session_ended");
            assert_eq!(
                workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::SelectedQueries("tenant-a"),
                        bounds()
                    )
                    .await["status"],
                "OK"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["requests"].as_array().unwrap().len(), 4, "{counts}");
            assert_eq!(counts["effects"], 0);
            eprintln!("WORK_TENANT_BINDING inherited UI confirmed; concurrent A/B; 4 authorized reads, 0 effects; replacement proof required; closed work denied");
            return;
        }
        if selected_leaves {
            use crate::native::AthRead;
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            let read_a = |op| workers.read_native_ath(&scope, &id, &page, op, bounds());
            let read_b = |op| workers.read_native_ath(peer, &id, peer_page, op, bounds());
            let a = read_a(AthRead::SelectedQueryDefinition {
                tenant: "tenant-a",
                id: "q-tenant-a",
            })
            .await;
            let b = read_b(AthRead::SelectedQueryDefinition {
                tenant: "tenant-b",
                id: "q-tenant-b",
            })
            .await;
            for (r, t, q) in [
                (&a, "tenant-a", "q-tenant-a"),
                (&b, "tenant-b", "q-tenant-b"),
            ] {
                assert_eq!(r["status"], "OK", "{r}");
                assert_eq!(r["data"]["selected_tenant_id"], t);
                assert_eq!(r["data"]["id"], q);
                assert_eq!(r["data"]["execution_authority"], "unverified");
            }
            let shared = read_a(AthRead::SelectedQueryDefinition {
                tenant: "tenant-a",
                id: "q-shared",
            })
            .await;
            assert_eq!(shared["status"], "OK", "{shared}");
            assert_eq!(shared["data"]["scope"], "shared");
            let own = "dddddddddddddddddddddddd";
            let references = || AthRead::SelectedWatcherReferences {
                tenant: "tenant-a",
                id: own,
            };
            assert_eq!(read_a(references()).await["status"], "OK");
            assert_eq!(read_b(references()).await["status"], "FORBIDDEN");
            assert_eq!(
                read_b(AthRead::SelectedQueryDefinition {
                    tenant: "tenant-b",
                    id: "q-tenant-a"
                })
                .await["status"],
                "NOT_OBSERVED"
            );
            assert_eq!(
                read_b(AthRead::SelectedWatcherReferences {
                    tenant: "tenant-b",
                    id: own
                })
                .await["status"],
                "NOT_OBSERVED"
            );
            for (variant, expected) in [
                ("custom-alert", "OK"),
                ("custom-alert-drift", "REVISION_CHANGED"),
            ] {
                writeln!(fixture.0.stdin.as_mut().unwrap(), "review-mode {variant}").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":variant})
                );
                let r = read_a(references()).await;
                assert_eq!(r["status"], expected, "{variant}: {r}");
                if expected == "OK" {
                    let config = &r["data"]["definition"]["configuration_evidence"];
                    assert_eq!(config["layout"], "custom_alert_action_local");
                    assert_eq!(config["custom_alert"]["event_name"], "custom_fixture");
                    assert_eq!(config["total_hits_gte"], json!([2]));
                    assert_eq!(r["data"]["execution_authority"], "unverified");
                    assert!(!r.to_string().contains("fixture-script-not-returned"));
                } else {
                    assert!(r.get("data").is_none());
                }
            }
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"review-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["posts"], 0);
            assert_eq!(counts["effects"], 0);
            eprintln!("SELECTED_ATH_LEAF_WITNESS two Work scopes, own/shared definition reads, foreign reference refused, Custom Alert structure and revision drift verified, zero POST/effect");
            return;
        }
        if review {
            use crate::native::AthRead;
            let profiles: Value = serde_json::from_str(include_str!(
                "../../tests/support/query_creation_profiles.json"
            ))
            .unwrap();
            let profile = profiles[0]["revision"].as_str().unwrap();
            let run = |tenant, query, pin| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedQueryReview {
                        tenant,
                        id: query,
                        profile_revision: pin,
                    },
                    bounds(),
                )
            };
            for (tenant, q, w) in [
                ("tenant-a", "q-tenant-a", "dddddddddddddddddddddddd"),
                ("tenant-b", "q-tenant-b", "eeeeeeeeeeeeeeeeeeeeeeee"),
            ] {
                let r = run(tenant, q, Some(profile)).await;
                assert_eq!(r["status"], "OK", "{r}");
                let d = &r["data"];
                assert_eq!(
                    d["query"]["conditions"]["conditions"]
                        .as_array()
                        .unwrap()
                        .len(),
                    2
                );
                assert_eq!(d["query"]["scope"], "selected");
                assert_eq!(d["inventory_count"], 3);
                assert_eq!(d["references"].as_array().unwrap().len(), 1);
                assert_eq!(d["references"][0]["id"], w);
                assert_eq!(d["other_observed"].as_array().unwrap().len(), 1);
                assert_eq!(d["other_observed"][0]["scope"], "shared");
                assert_eq!(d["unresolved"].as_array().unwrap().len(), 1);
                assert_eq!(d["preview"]["reason"], "selected_wire_unverified");
                assert_eq!(d["preview"]["state"], "not_executed");
            }
            let shared = run("tenant-a", "q-shared", Some(profile)).await;
            assert_eq!(shared["status"], "OK", "{shared}");
            assert_eq!(shared["data"]["query"]["scope"], "shared");
            assert_eq!(
                shared["data"]["query"]["conditions"]["conditions"][0]["conditions"][0]
                    ["caseSensitive"],
                false
            );
            assert_eq!(
                shared["data"]["query"]["execution_shape"],
                "extended_definition"
            );
            assert_eq!(shared["data"]["references"][0]["scope"], "shared");
            assert_eq!(shared["data"]["preview"]["reason"], "shared_definition");
            let unpinned = run("tenant-a", "q-tenant-a", None).await;
            assert_eq!(unpinned["data"]["preview"]["reason"], "profile_unqualified");
            assert_eq!(
                run("tenant-b", "q-tenant-a", Some(profile)).await["status"],
                "NOT_OBSERVED"
            );
            assert_eq!(
                run("all-tenants", "q-shared", Some(profile)).await["status"],
                "INVALID_INPUT"
            );
            for (variant, expected) in [
                ("foreign-list", "FORBIDDEN"),
                ("foreign-detail", "FORBIDDEN"),
                ("query-drift", "REVISION_CHANGED"),
                ("unknown-condition", "NOT_OBSERVED"),
                ("extended", "OK"),
                ("inventory-drift", "REVISION_CHANGED"),
                ("watcher-drift", "REVISION_CHANGED"),
                ("watcher-denied", "FORBIDDEN"),
            ] {
                writeln!(fixture.0.stdin.as_mut().unwrap(), "review-mode {variant}").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":variant})
                );
                let r = run("tenant-a", "q-tenant-a", Some(profile)).await;
                assert_eq!(r["status"], expected, "{variant}: {r}");
                if expected == "OK" {
                    assert_eq!(r["data"]["preview"]["reason"], "extended_definition");
                } else {
                    assert!(r.get("data").is_none());
                }
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"review-count\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                let counts: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(counts["posts"], 0);
                assert_eq!(counts["effects"], 0);
                eprintln!("SELECTED_QUERY_REVIEW {variant}: {expected} {counts}");
            }
            return;
        }
        if case_evidence {
            use crate::native::AnalysisSource;
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            let collect = || {
                workers.native_soc_case_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    "case-tenant-a",
                    bounds(),
                )
            };
            // Foreign work/tenant and exact Case ownership must fail before
            // the caller can receive any evidence receipt.
            let refused = workers
                .native_soc_case_evidence(
                    peer,
                    &id,
                    peer_page,
                    "tenant-a",
                    "case-tenant-a",
                    bounds(),
                )
                .await;
            assert_eq!(refused, json!({"status":"FORBIDDEN"}));
            let refused = workers
                .native_soc_case_evidence(&scope, &id, &page, "tenant-a", "case-tenant-b", bounds())
                .await;
            assert_eq!(refused, json!({"status":"FORBIDDEN"}));
            for (variant, expected, reported, observed, sources, reads) in [
                ("normal", "OK", 5, 5, 5u64, 10),
                ("ten-alerts", "OK", 10, 10, 10, 20),
                ("partial", "OK", 7, 5, 5, 10),
                ("empty", "OK", 0, 0, 0, 0),
                ("missing", "OK", 2, 0, 0, 0),
                ("old-place", "FORBIDDEN", 0, 0, 0, 4),
                ("old-places", "FORBIDDEN", 0, 0, 0, 0),
                ("late-foreign", "FORBIDDEN", 0, 0, 0, 10),
                ("relation-drift", "REVISION_CHANGED", 0, 0, 0, 5),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "case-evidence-mode {variant}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":variant})
                );
                let result = collect().await;
                assert_eq!(result["status"], expected, "{variant}: {result}");
                if expected == "OK" {
                    let d = &result["data"];
                    assert_eq!(result["work_session"], scope.work);
                    assert_eq!(d["case_id"], "case-tenant-a");
                    assert_eq!(d["selected_tenant_id"], "tenant-a");
                    assert_eq!(d["reported_alert_count"], reported);
                    assert_eq!(d["observed_alert_count"], observed);
                    assert_eq!(d["source_document_count"], sources);
                    assert_eq!(
                        d["association_coverage"],
                        if reported == observed {
                            "count_matched"
                        } else {
                            "partial"
                        }
                    );
                    assert_eq!(
                        d["native_source_coverage"],
                        if sources == 0 {
                            "not_observed"
                        } else if sources == reported {
                            "count_matched"
                        } else {
                            "partial"
                        }
                    );
                    assert_eq!(
                        d["collection_state"],
                        if sources == 0 {
                            "no_observed_associations"
                        } else {
                            "observed_set_collected"
                        }
                    );
                    assert!(d["next_offset"].is_null());
                    assert_eq!(d["completeness"], "unverified");
                    assert_eq!(d["native_source_record_family"], "ser");
                    assert_eq!(d["original_event_coverage"], "unverified");
                    assert_eq!(d["effect"], "none");
                    assert_eq!(
                        d["source_receipts"].as_array().unwrap().len(),
                        usize::from(sources > 0)
                    );
                    let receipt = &d["target_receipt"];
                    assert_eq!(
                        receipt["uri"],
                        format!(
                            "isoc-artifact://download/{}/{id}/{}",
                            scope.work,
                            receipt["id"].as_str().unwrap()
                        )
                    );
                    if sources > 0 {
                        let bundle = &d["source_receipts"][0];
                        assert_eq!(bundle["source_page_count"], sources.div_ceil(4));
                        assert_eq!(bundle["source_document_count"], sources);
                        assert_eq!(
                            bundle["uri"],
                            format!(
                                "isoc-artifact://download/{}/{id}/{}",
                                scope.work,
                                bundle["id"].as_str().unwrap()
                            )
                        );
                        // Existing receipt-based follow-up recognizes the
                        // completed collection, not a new arbitrary cursor.
                        let target = AnalysisSource {
                            id: receipt["id"].as_str().unwrap(),
                            sha256: receipt["sha256"].as_str().unwrap(),
                        };
                        let prior = AnalysisSource {
                            id: bundle["id"].as_str().unwrap(),
                            sha256: bundle["sha256"].as_str().unwrap(),
                        };
                        let locators = workers
                            .native_soc_original_references(
                                &scope,
                                &id,
                                &page,
                                "tenant-a",
                                &prior,
                                bounds(),
                            )
                            .await;
                        assert_eq!(locators["status"], "OK", "{locators}");
                        assert_eq!(locators["data"]["ser_source_count"], sources);
                        assert_eq!(locators["data"]["observed_locator_count"], 0);
                        assert_eq!(locators["data"]["original_event_coverage"], "unverified");
                        assert!(locators["data"]["items"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|r| r["reference_state"] == "not_returned"));
                        let wrong = AnalysisSource {
                            id: prior.id,
                            sha256: &"0".repeat(64),
                        };
                        assert_eq!(
                            workers
                                .native_soc_original_references(
                                    &scope,
                                    &id,
                                    &page,
                                    "tenant-a",
                                    &wrong,
                                    bounds()
                                )
                                .await["status"],
                            "ARTIFACT_UNAVAILABLE"
                        );
                        assert_eq!(
                            workers
                                .native_soc_original_references(
                                    peer,
                                    &id,
                                    peer_page,
                                    "tenant-a",
                                    &prior,
                                    bounds()
                                )
                                .await["status"],
                            "FORBIDDEN"
                        );
                        let complete = workers
                            .native_soc_receipt_followup(
                                &scope,
                                &id,
                                &page,
                                "tenant-a",
                                &target,
                                Some(&prior),
                                &[],
                                bounds(),
                            )
                            .await;
                        assert_eq!(complete["status"], "NOT_OBSERVED", "{complete}");
                    }
                } else if variant.starts_with("old-") {
                    // A Case whose Alerts cannot be read is refused with what kept them, never told as one without Alerts.
                    let d = &result["data"];
                    assert_eq!(d["reason"], "alerts_of_the_case_cannot_be_read", "{result}");
                    assert_eq!(d["reported_alert_count"], 5);
                    assert_eq!(d["observed_alert_count"], reads);
                    assert_eq!(d["unread_alert_count"], 5 - reads);
                    assert_eq!(
                        d["unread_reasons"],
                        json!({"place_in_an_unknown_form":5 - reads})
                    );
                } else {
                    assert!(result.get("data").is_none(), "{variant}: {result}");
                }
                writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                let counts: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(counts["reads"], reads, "{variant}: {counts}");
                assert_eq!(counts["effects"], 0);
                eprintln!("CASE_EVIDENCE {variant}: {expected}, {counts}");
            }
            // Force the real 4 MiB file cap with 36 individually valid
            // native source records. Existing receipt continuation must
            // chain all records in one bounded call, not restart at zero.
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "case-evidence-mode large-bundle"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"large-bundle"})
            );
            let result = workers
                .native_soc_case_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    "case-tenant-a",
                    crate::pages::Bounds {
                        deadline: Instant::now() + Duration::from_secs(120),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                )
                .await;
            assert_eq!(result["status"], "OK", "{result}");
            let d = &result["data"];
            assert_eq!(d["reported_alert_count"], 36);
            assert_eq!(d["observed_alert_count"], 36);
            assert_eq!(d["source_document_count"], 36);
            assert_eq!(d["collection_state"], "observed_set_collected");
            assert!(d["next_offset"].is_null());
            let bundles = d["source_receipts"].as_array().unwrap();
            assert_eq!(bundles.len(), 2, "{bundles:?}");
            assert_eq!(bundles[0]["source_document_count"], 32);
            assert_eq!(bundles[0]["next_offset"], 32);
            assert_eq!(bundles[1]["source_document_count"], 4);
            assert!(bundles[1]["next_offset"].is_null());
            let transport = workers.pin_native(&scope, &id).await.unwrap();
            let store = transport.artifacts().await.unwrap();
            let mut seen = std::collections::BTreeSet::new();
            let mut offset = 0u64;
            for bundle in bundles {
                let reach_artifact::ReadOutcome::Data { bytes, .. } = store.lock().unwrap().read(
                    bundle["id"].as_str().unwrap(),
                    &reach_artifact::ReadOptions {
                        offset: Some(0),
                        limit: Some(4 * 1024 * 1024),
                        defer_delivery: true,
                    },
                ) else {
                    panic!("missing persisted bundle")
                };
                assert!(bytes.len() <= 4 * 1024 * 1024);
                use sha2::{Digest, Sha256};
                assert_eq!(bundle["sha256"], format!("{:x}", Sha256::digest(&bytes)));
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                assert!(crate::native::valid_source_bundle(&body));
                assert_eq!(body["parameters"]["offset"], offset);
                for p in body["pages"].as_array().unwrap() {
                    for r in p["result"]["data"]["associated_alerts"].as_array().unwrap() {
                        assert!(seen.insert(format!(
                            "{}/{}",
                            r["index"].as_str().unwrap(),
                            r["id"].as_str().unwrap()
                        )));
                        assert_eq!(
                            r["source"]["fixture_padding"].as_str().unwrap().len(),
                            120000
                        );
                        offset += 1;
                    }
                }
            }
            assert_eq!(seen.len(), 36);
            assert_eq!(offset, 36);
            let as_source = |v: &Value| {
                (
                    v["id"].as_str().unwrap().to_owned(),
                    v["sha256"].as_str().unwrap().to_owned(),
                )
            };
            let (target_id, target_sha) = as_source(&d["target_receipt"]);
            let target = AnalysisSource {
                id: &target_id,
                sha256: &target_sha,
            };
            let (first_id, first_sha) = as_source(&bundles[0]);
            let first = AnalysisSource {
                id: &first_id,
                sha256: &first_sha,
            };
            let (last_id, last_sha) = as_source(&bundles[1]);
            let last = AnalysisSource {
                id: &last_id,
                sha256: &last_sha,
            };
            let wrong = AnalysisSource {
                id: &first_id,
                sha256: &last_sha,
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts_before: Value = serde_json::from_str(&line).unwrap();
            let status = workers
                .native_soc_case_evidence_prefix(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    std::slice::from_ref(&first),
                    bounds(),
                )
                .await;
            assert_eq!(status["status"], "OK", "{status}");
            assert_eq!(status["data"]["collection_state"], "retained_prefix");
            assert_eq!(status["data"]["retained_source_document_count"], 32);
            assert_eq!(status["data"]["next_offset"], 32);
            let complete = workers
                .native_soc_case_evidence_prefix(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    &[first.clone(), last.clone()],
                    bounds(),
                )
                .await;
            assert_eq!(complete["status"], "OK", "{complete}");
            assert_eq!(
                complete["data"]["collection_state"],
                "retained_observed_set"
            );
            assert_eq!(complete["data"]["retained_source_document_count"], 36);
            assert_eq!(
                complete["data"]["source_receipts"][1]["source_start_offset"],
                32
            );
            assert_eq!(
                complete["data"]["source_receipts"][1]["source_document_count"],
                4
            );
            assert!(complete["data"]["next_offset"].is_null());
            assert_eq!(complete["data"]["original_event_coverage"], "unverified");
            for (receipts, error) in [
                (vec![last.clone()], "REVISION_CHANGED"),
                (vec![first.clone(), first.clone()], "INVALID_INPUT"),
                (vec![wrong.clone()], "ARTIFACT_UNAVAILABLE"),
            ] {
                let rejected = workers
                    .native_soc_case_evidence_prefix(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &target,
                        &receipts,
                        bounds(),
                    )
                    .await;
                assert_eq!(rejected, json!({"status":error}));
            }
            let analysis_raw = serde_json::to_vec(&json!({
                "tenant_id":"tenant-a","target":{"kind":"case","id":"case-tenant-a"},
                "analysis_timestamp_ms":crate::now(),"model":"fixture","model_version":"1",
                "assessment":{"summary":"Retained Case sources","verdict":"unknown_inconclusive",
                    "confidence":40,"key_findings":[],"supporting_evidence":[],"mitre_attack":[],
                    "investigation_reasoning":"Fixture only","impact_assessment":"Unknown",
                    "timeline":[],"related_entities":[],"recommended_actions":[]},"alerts":[]
            }))
            .unwrap();
            for (receipts, expected, count, next) in [
                (vec![first.clone()], "retained_prefix", 32, json!(32)),
                (
                    vec![first.clone(), last.clone()],
                    "retained_observed_set",
                    36,
                    Value::Null,
                ),
            ] {
                let reply = workers
                    .native_soc_analysis_artifact(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &target,
                        &receipts,
                        &analysis_raw,
                        bounds(),
                    )
                    .await;
                assert_eq!(reply["status"], "OK", "{reply}");
                let reach_artifact::ReadOutcome::Data { bytes, .. } = store.lock().unwrap().read(
                    reply["data"]["id"].as_str().unwrap(),
                    &reach_artifact::ReadOptions {
                        offset: Some(0),
                        limit: Some(4 * 1024 * 1024),
                        defer_delivery: true,
                    },
                ) else {
                    panic!("analysis was not retained")
                };
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    v["coverage"]["case_source_chain"],
                    json!({
                        "state":expected,"retained_source_document_count":count,
                        "observed_alert_count":36,"next_offset":next,
                        "snapshot":"non_atomic","completeness":"unverified"
                    })
                );
                assert_eq!(v["coverage"]["native_source_alert_count"], count);
                assert_eq!(v["coverage"]["original_event_coverage"], "unverified");
                assert_eq!(
                    v["source_artifacts"].as_array().unwrap().len(),
                    receipts.len() + 1
                );
                // The fixture exercises many independent review scenarios
                // in one Work. Release only these checked, superseded
                // intermediate analyses without changing the real quotas.
                store
                    .lock()
                    .unwrap()
                    .discard(reply["data"]["id"].as_str().unwrap());
            }
            for (receipts, error) in [
                (vec![last.clone()], "REVISION_CHANGED"),
                (vec![last.clone(), first.clone()], "REVISION_CHANGED"),
                (vec![first.clone(), first.clone()], "INVALID_INPUT"),
                (vec![first.clone(), wrong.clone()], "INVALID_INPUT"),
                (vec![wrong.clone()], "ARTIFACT_UNAVAILABLE"),
            ] {
                let rejected = workers
                    .native_soc_analysis_artifact(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &target,
                        &receipts,
                        &analysis_raw,
                        bounds(),
                    )
                    .await;
                assert_eq!(rejected, json!({"status":error}));
            }
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts_after: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                counts_after, counts_before,
                "retained recovery must not call upstream"
            );
            let refusal = workers
                .native_soc_resume_case_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    &wrong,
                    bounds(),
                )
                .await;
            assert_eq!(refusal, json!({"status":"ARTIFACT_UNAVAILABLE"}));
            let done = workers
                .native_soc_resume_case_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    &last,
                    bounds(),
                )
                .await;
            assert_eq!(done, json!({"status":"NOT_OBSERVED"}));
            let continued = workers
                .native_soc_resume_case_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    &first,
                    bounds(),
                )
                .await;
            assert_eq!(continued["status"], "OK", "{continued}");
            let segment = &continued["data"];
            assert_eq!(segment["source_start_offset"], 32);
            assert_eq!(segment["source_document_count"], 4);
            assert_eq!(segment["native_source_coverage"], "partial");
            assert_eq!(
                segment["collection_state"],
                "remaining_observed_set_collected"
            );
            assert_eq!(segment["original_event_coverage"], "unverified");
            assert_eq!(segment["observed_alert_count"], 36);
            assert_eq!(segment["target_receipt"]["sha256"], target_sha);
            assert_eq!(segment["source_receipts"].as_array().unwrap().len(), 1);
            assert!(segment["next_offset"].is_null());
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["effects"], 0);
            eprintln!("CASE_EVIDENCE_MULTI_BUNDLE 36 unique raw records, two SHA-verified files, actual 4 MiB cap; {counts}");
            let mut review_analysis: Value = serde_json::from_slice(&analysis_raw).unwrap();
            let assessment = review_analysis["assessment"].clone();
            review_analysis["alerts"] = json!(seen
                .iter()
                .take(17)
                .map(|key| {
                    let (index, id) = key.split_once('/').unwrap();
                    json!({"alert":{"index":index,"id":id},"assessment":assessment})
                })
                .collect::<Vec<_>>());
            review_analysis["analysis_timestamp_ms"] = json!(crate::now());
            let submitted = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &target,
                    &[first.clone(), last.clone()],
                    &serde_json::to_vec(&review_analysis).unwrap(),
                    bounds(),
                )
                .await;
            assert_eq!(submitted["status"], "OK", "{submitted}");
            let analysis_receipt = AnalysisSource {
                id: submitted["data"]["id"].as_str().unwrap(),
                sha256: submitted["data"]["sha256"].as_str().unwrap(),
            };
            assert_eq!(
                workers
                    .native_soc_analysis_review(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &analysis_receipt,
                        bounds()
                    )
                    .await,
                json!({"status":"LIMIT_EXCEEDED"})
            );
            let review_bounds = || crate::pages::Bounds {
                deadline: Instant::now() + Duration::from_secs(120),
                cancellation: tokio_util::sync::CancellationToken::new(),
            };
            let stored_review = workers
                .native_soc_analysis_review_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &analysis_receipt,
                    review_bounds(),
                )
                .await;
            assert_eq!(stored_review["status"], "OK", "{stored_review}");
            let review_receipt = AnalysisSource {
                id: stored_review["data"]["id"].as_str().unwrap(),
                sha256: stored_review["data"]["sha256"].as_str().unwrap(),
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let verify_before: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                verify_before["reads"].as_u64(),
                counts["reads"].as_u64().map(|n| n + 36 + 17 + 36)
            );
            let verify = workers
                .native_soc_analysis_review_readback(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &analysis_receipt,
                    &review_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(verify["status"], "OK", "{verify}");
            assert_eq!(verify["data"]["exact_ser_rechecked_count"], 17);
            assert_eq!(verify["data"]["upstream_rechecked"], false);
            assert_eq!(verify["data"]["original_event_coverage"], "unverified");
            let wrong_review = AnalysisSource {
                id: review_receipt.id,
                sha256: analysis_receipt.sha256,
            };
            let bad = workers
                .native_soc_analysis_review_readback(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &analysis_receipt,
                    &wrong_review,
                    bounds(),
                )
                .await;
            assert_eq!(bad, json!({"status":"ARTIFACT_UNAVAILABLE"}));
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), verify_before);
            let before_len = store.lock().unwrap().list().data.unwrap()["artifacts"]
                .as_array()
                .unwrap()
                .len();
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "case-evidence-mode large-review-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                workers
                    .native_soc_analysis_review_artifact(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &analysis_receipt,
                        review_bounds()
                    )
                    .await,
                json!({"status":"REVISION_CHANGED"})
            );
            let after_len = store.lock().unwrap().list().data.unwrap()["artifacts"]
                .as_array()
                .unwrap()
                .len();
            assert_eq!(after_len, before_len);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "case-evidence-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let late: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(late["reviewDriftAt"], 36 + 17);
            assert_eq!(late["effects"], 0);
            return;
        }
        if receipt_epoch {
            use crate::native::{AnalysisSource, NativeScheduleTransport, SocRead};
            let receipt = workers
                .native_soc_artifact(
                    &scope,
                    &id,
                    &page,
                    SocRead::SelectedCollection {
                        tenant: "tenant-a",
                        start: 0,
                        end: 3599999,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(receipt["status"], "OK", "{receipt}");
            assert_eq!(receipt["work_session"], scope.work);
            let artifact_id = receipt["data"]["id"].as_str().unwrap();
            assert_eq!(
                receipt["data"]["uri"],
                format!("isoc-artifact://download/{}/{id}/{artifact_id}", scope.work)
            );
            let source = AnalysisSource {
                id: artifact_id,
                sha256: receipt["data"]["sha256"].as_str().unwrap(),
            };
            let refs = [
                ("report-tenant-a-0-0", "aella-ser-fixture"),
                ("report-tenant-a-0-1", "aella-ser-fixture-other"),
            ];
            let old = workers.pin_native(&scope, &id).await.unwrap();
            let store = old.artifacts().await.unwrap();
            let allocation = soc_analysis::allocation_digest(&scope, &old.lease, &old.record);
            let plan = tokio::task::block_in_place(|| {
                crate::native::load_source_followup(
                    &mut store.lock().unwrap(),
                    &source,
                    None,
                    "tenant-a",
                    &refs,
                    &id,
                    &page,
                    &allocation,
                    now(),
                )
            })
            .unwrap();
            assert!(old.tenant_current(&page, "tenant-a"));
            assert!(old.control.claim_for_person());
            old.control.returned_to_ai();
            assert_eq!(
                workers
                    .verify_native_tenant(&scope, &id, &page, "tenant-a", bounds())
                    .await["status"],
                "OK"
            );
            assert!(!old.current().await);
            let denied = workers
                .native_soc_artifact_pinned(
                    &old,
                    &page,
                    plan.inputs[0].clone(),
                    bounds(),
                    plan.inputs.len(),
                    Some(plan.inputs.clone()),
                    Some(&plan),
                )
                .await;
            assert_eq!(denied["status"], "ROUTE_UNAVAILABLE", "{denied}");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing scoped artifact list");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
            drop(old);
            let fresh = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    None,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(fresh["status"], "OK", "{fresh}");
            assert_eq!(fresh["data"]["source_document_count"], 2);
            assert_eq!(fresh["work_session"], scope.work);
            let batch_id = fresh["data"]["id"].as_str().unwrap();
            assert_eq!(
                fresh["data"]["uri"],
                format!("isoc-artifact://download/{}/{id}/{batch_id}", scope.work)
            );
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            let foreign = workers
                .native_soc_receipt_followup(
                    peer,
                    &id,
                    peer_page,
                    "tenant-b",
                    &source,
                    None,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(foreign["status"], "ARTIFACT_UNAVAILABLE", "{foreign}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["effects"], 0);
            eprintln!("RECEIPT_EPOCH_WITNESS prior pin refused after same-tenant reproof; fresh two-index receipt followup passed; foreign Work denied; no effect");
            return;
        }
        if investigation {
            use crate::native::SocRead;
            // Padded SER identities witnessed on POC APAC, using synthetic
            // UUIDs/index. Keep other fixtures on the legacy simple shape.
            let alert_a =
                "12345678-1234-4123-8123-123456789aba1797468000000-YWVsbGEtc2VyLWZpeHR1cmU=";
            let alert_b =
                "12345678-1234-4123-8123-123456789abb1797468000000-YWVsbGEtc2VyLWZpeHR1cmU=";
            let run = |tenant, case_id, alert_id| {
                workers.read_native_soc(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    SocRead::SelectedInvestigation {
                        tenant,
                        case_id,
                        alert: (alert_id, "aella-ser-fixture"),
                        start: 0,
                        end: 3599999,
                        min_score: Some(70.0),
                        include_source: false,
                    },
                    bounds(),
                )
            };
            let artifact = |tenant, case_id, alert_id| {
                workers.native_soc_selected_investigation_artifact(
                    &scope,
                    &id,
                    &page,
                    tenant,
                    case_id,
                    (alert_id, "aella-ser-fixture"),
                    0,
                    3599999,
                    Some(70.0),
                    false,
                    bounds(),
                )
            };
            for (tenant, c, a) in [
                ("tenant-a", "case-tenant-a", alert_a),
                ("tenant-b", "case-tenant-b", alert_b),
            ] {
                let r = run(tenant, c, a).await;
                assert_eq!(r["status"], "OK", "{r}");
                let d = &r["data"];
                assert_eq!(d["case"]["related_alert"]["id"], a);
                assert_eq!(d["case"]["cust_id"], tenant);
                assert_eq!(d["alert"]["tenantid"], tenant);
                assert_eq!(d["collection"]["collected"], 52);
                assert_eq!(d["collection"]["duplicates"], 1);
                assert_eq!(d["collection"]["unkeyed"], 1);
                assert_eq!(d["relationship"], "observed");
                assert_eq!(d["snapshot"], "non_atomic");
                assert_eq!(d["execution_authority"], "unverified");
                assert!(d["collection"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r["tenantid"] == tenant));
            }
            assert_eq!(
                run("tenant-b", "case-tenant-a", alert_a).await["status"],
                "FORBIDDEN"
            );
            assert_eq!(
                run("all-tenants", "case-tenant-a", alert_a).await["status"],
                "INVALID_INPUT"
            );
            assert_eq!(
                run("missing", "case-tenant-a", alert_a).await["status"],
                "FORBIDDEN"
            );
            let receipt = artifact("tenant-a", "case-tenant-a", alert_a).await;
            assert_eq!(receipt["status"], "OK", "{receipt}");
            let metadata = &receipt["data"];
            let artifact_id = metadata["id"].as_str().unwrap().to_owned();
            let total = metadata["bytes"].as_u64().unwrap() as usize;
            let mut bytes = Vec::new();
            while bytes.len() < total {
                let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data {
                    bytes: chunk,
                    range_start,
                    ..
                })) = workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: artifact_id.clone(),
                            options: reach_artifact::ReadOptions {
                                offset: Some(bytes.len() as i64),
                                ..Default::default()
                            },
                        },
                    )
                    .await
                else {
                    panic!("missing investigation range");
                };
                assert_eq!(range_start, Some(bytes.len() as u64));
                assert!(!chunk.is_empty());
                bytes.extend_from_slice(&chunk);
            }
            assert_eq!(bytes.len(), total);
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                metadata["sha256"].as_str().unwrap()
            );
            let evidence: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(evidence["operation"], "internal.soc.selected_investigation");
            assert_eq!(
                evidence["result"]["data"]["case"]["related_alert"]["id"],
                alert_a
            );
            assert_eq!(evidence["result"]["data"]["collection"]["collected"], 52);
            assert_eq!(evidence["work_session"], scope.work);
            assert_eq!(evidence["work_generation"], scope.generation);
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            let peer_read = workers
                .read_native_soc(
                    peer,
                    &id,
                    peer_page,
                    SocRead::SelectedInvestigation {
                        tenant: "tenant-b",
                        case_id: "case-tenant-b",
                        alert: (alert_b, "aella-ser-fixture"),
                        start: 0,
                        end: 3599999,
                        min_score: Some(70.0),
                        include_source: false,
                    },
                    bounds(),
                )
                .await;
            assert_eq!(peer_read["status"], "OK", "{peer_read}");
            assert_eq!(peer_read["data"]["case"]["cust_id"], "tenant-b");
            let foreign = workers
                .artifact(
                    member,
                    &peer.work,
                    &id,
                    ArtifactOp::Read {
                        id: artifact_id.clone(),
                        options: Default::default(),
                    },
                )
                .await;
            assert!(!matches!(
                foreign,
                Some(ArtifactAnswer::Read(
                    reach_artifact::ReadOutcome::Data { .. }
                ))
            ));
            let wrong_page = workers
                .read_native_soc(
                    peer,
                    &id,
                    &page,
                    SocRead::SelectedInvestigation {
                        tenant: "tenant-a",
                        case_id: "case-tenant-a",
                        alert: (alert_a, "aella-ser-fixture"),
                        start: 0,
                        end: 3599999,
                        min_score: Some(70.0),
                        include_source: false,
                    },
                    bounds(),
                )
                .await;
            assert_ne!(wrong_page["status"], "OK", "{wrong_page}");
            workers
                .settings
                .works
                .close(member, "native-fixture-peer", &peer.work)
                .unwrap();
            assert!(workers.pin_native(peer, &id).await.is_none());
            assert!(workers.close_work(member, &peer.work).await);
            assert!(workers.pin_native(&scope, &id).await.is_some());
            for (variant, expected, cases, relations, alerts, pages) in [
                ("missing-relation", "NOT_OBSERVED", 1, 1, 0, 0),
                ("duplicate-relation", "UPSTREAM_ERROR", 1, 1, 0, 0),
                ("foreign-alert", "FORBIDDEN", 1, 1, 1, 0),
                ("late-foreign", "FORBIDDEN", 1, 1, 2, 2),
                ("case-drift", "REVISION_CHANGED", 2, 2, 4, 2),
                ("relation-drift", "NOT_OBSERVED", 2, 2, 2, 2),
                ("alert-drift", "REVISION_CHANGED", 2, 2, 4, 2),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "investigation-mode {variant}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":variant})
                );
                let denied = artifact("tenant-a", "case-tenant-a", alert_a).await;
                assert_eq!(denied["status"], expected, "{variant}: {denied}");
                assert!(denied.get("data").is_none());
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"investigation-count\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({
                    "cases":cases,"relations":relations,"alerts":alerts,"pages":pages,"effects":0}),
                    "{variant}"
                );
                let Some(ArtifactAnswer::Reply(list)) = workers
                    .artifact(member, &scope.work, &id, ArtifactOp::List)
                    .await
                else {
                    panic!("missing list");
                };
                assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
                eprintln!("SELECTED_INVESTIGATION {variant}: {expected}, no new artifact");
            }
            // Return to the normal fixture before exercising the independent
            // receipt-to-analysis path. All source bytes originate in the Core.
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-mode normal\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );
            let standalone = |start| {
                workers.native_soc_standalone_evidence(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    (alert_a, "aella-ser-fixture"),
                    start,
                    3599999,
                    Some(70.0),
                    bounds(),
                )
            };
            assert_eq!(standalone(2000).await, json!({"status":"INVALID_INPUT"}));
            for (mode, status) in [
                ("late-foreign", "FORBIDDEN"),
                ("standalone-late-source", "REVISION_CHANGED"),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "investigation-mode {mode}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                let denied = standalone(0).await;
                assert_eq!(denied, json!({"status":status}), "{mode}: {denied}");
                let Some(ArtifactAnswer::Reply(list)) = workers
                    .artifact(member, &scope.work, &id, ArtifactOp::List)
                    .await
                else {
                    panic!("missing list after standalone refusal")
                };
                assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
            }
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let v = standalone(0).await;
            assert_eq!(v["status"], "OK", "{v}");
            assert_eq!(v["data"]["target_timestamp_ms"], 1500);
            assert_eq!(v["data"]["observed_context_count"], 52);
            assert_eq!(v["data"]["context_relationship"], "unverified");
            assert_eq!(v["data"]["original_event_coverage"], "unverified");
            assert_eq!(v["data"]["effect"], "none");
            let source = crate::native::AnalysisSource {
                id: v["data"]["target_receipt"]["id"].as_str().unwrap(),
                sha256: v["data"]["target_receipt"]["sha256"].as_str().unwrap(),
            };
            let extra = crate::native::AnalysisSource {
                id: v["data"]["context_receipt"]["id"].as_str().unwrap(),
                sha256: v["data"]["context_receipt"]["sha256"].as_str().unwrap(),
            };
            let refs = [
                ("report-tenant-a-0-0", "aella-ser-fixture"),
                ("report-tenant-a-0-1", "aella-ser-fixture-other"),
            ];
            let wrong = crate::native::AnalysisSource {
                id: extra.id,
                sha256: &"0".repeat(64),
            };
            for (tenant, receipt, selection, expected) in [
                ("tenant-a", &wrong, &refs[..], "ARTIFACT_UNAVAILABLE"),
                ("tenant-b", &extra, &refs[..], "FORBIDDEN"),
                (
                    "tenant-a",
                    &extra,
                    &[("unobserved", "aella-ser-fixture")][..],
                    "NOT_OBSERVED",
                ),
            ] {
                let denied = workers
                    .native_soc_receipt_followup(
                        &scope,
                        &id,
                        &page,
                        tenant,
                        receipt,
                        None,
                        selection,
                        bounds(),
                    )
                    .await;
                assert_eq!(denied["status"], expected, "{denied}");
            }
            let batch = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &extra,
                    None,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(batch["status"], "OK", "{batch}");
            assert_eq!(batch["data"]["source_document_count"], 2);
            let supporting = crate::native::AnalysisSource {
                id: batch["data"]["id"].as_str().unwrap(),
                sha256: batch["data"]["sha256"].as_str().unwrap(),
            };
            // A foreign second row must discard the entire batch, even
            // after the first row has already returned.
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode batch-foreign"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"batch-foreign"})
            );
            let rejected = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &extra,
                    None,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(rejected["status"], "FORBIDDEN", "{rejected}");
            assert!(rejected.get("data").is_none());
            let invalid = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &extra,
                    None,
                    &[refs[0], refs[0]],
                    bounds(),
                )
                .await;
            assert_eq!(invalid["status"], "INVALID_INPUT");
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );
            let reference = json!({"id":alert_a,"index":"aella-ser-fixture"});
            let analysis = json!({"tenant_id":"tenant-a","target":{"kind":"alert","alert":reference},
                "analysis_timestamp_ms":crate::now(),"model":"fixture","model_version":"1",
                "assessment":{"summary":"Observed alert","verdict":"unknown_inconclusive","confidence":40,
                "key_findings":[],"supporting_evidence":[reference,{"id":refs[1].0,"index":refs[1].1}],"mitre_attack":[],
                "investigation_reasoning":"Fixture only","impact_assessment":"Unknown",
                "timeline":[],"related_entities":[],"recommended_actions":[]},"alerts":[]});
            let raw = serde_json::to_vec(&analysis).unwrap();
            let wrong = crate::native::AnalysisSource {
                id: source.id,
                sha256: &"0".repeat(64),
            };
            let denied = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &wrong,
                    &[],
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "ARTIFACT_UNAVAILABLE", "{denied}");
            let denied = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-b",
                    &source,
                    &[],
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "FORBIDDEN", "{denied}");
            let denied = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    std::slice::from_ref(&source),
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "INVALID_INPUT", "{denied}");
            let denied = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    &[],
                    &raw,
                    crate::pages::Bounds {
                        deadline: Instant::now(),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                )
                .await;
            assert_eq!(denied["status"], "DEADLINE_REACHED", "{denied}");
            let result = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    &[extra.clone(), supporting.clone()],
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(result["status"], "OK", "{result}");
            let alert_review_receipt = crate::native::AnalysisSource {
                id: result["data"]["id"].as_str().unwrap(),
                sha256: result["data"]["sha256"].as_str().unwrap(),
            };
            let reviewed = workers
                .native_soc_analysis_review(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &alert_review_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(reviewed["status"], "OK", "{reviewed}");
            assert_eq!(reviewed["data"]["target_result"], "matched");
            assert_eq!(reviewed["data"]["cited_or_classified_reference_count"], 2);
            assert_eq!(reviewed["data"]["exact_ser_rechecked_count"], 2);
            assert_eq!(reviewed["data"]["references_without_exact_ser_count"], 0);
            assert_eq!(reviewed["data"]["original_event_coverage"], "unverified");
            assert_eq!(reviewed["data"]["effect"], "none");
            let summary_only = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    std::slice::from_ref(&extra),
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(summary_only["status"], "OK", "{summary_only}");
            let summary_receipt = crate::native::AnalysisSource {
                id: summary_only["data"]["id"].as_str().unwrap(),
                sha256: summary_only["data"]["sha256"].as_str().unwrap(),
            };
            let reviewed = workers
                .native_soc_analysis_review(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &summary_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(reviewed["status"], "OK", "{reviewed}");
            assert_eq!(reviewed["data"]["exact_ser_rechecked_count"], 1);
            assert_eq!(reviewed["data"]["references_without_exact_ser_count"], 1);
            let sealed = workers
                .native_soc_analysis_review_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &summary_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(sealed["status"], "OK", "{sealed}");
            let sealed_receipt = crate::native::AnalysisSource {
                id: sealed["data"]["id"].as_str().unwrap(),
                sha256: sealed["data"]["sha256"].as_str().unwrap(),
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "investigation-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let handoff_before: Value = serde_json::from_str(&line).unwrap();
            let mismatched = workers
                .native_soc_reviewed_handoff(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &alert_review_receipt,
                    &sealed_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(mismatched, json!({"status":"ARTIFACT_UNAVAILABLE"}));
            let artifact = workers
                .native_soc_reviewed_handoff(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &summary_receipt,
                    &sealed_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(artifact["status"], "OK", "{artifact}");
            let handoff = crate::native::AnalysisSource {
                id: artifact["data"]["id"].as_str().unwrap(),
                sha256: artifact["data"]["sha256"].as_str().unwrap(),
            };
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: handoff.id.to_owned(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("reviewer briefing missing")
            };
            assert_eq!(handoff.sha256, format!("{:x}", Sha256::digest(&bytes)));
            let report: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(report["assessment_origin"], "external_agent");
            assert_eq!(
                report["case_or_alert_assessment"]["external_verdict"],
                "unknown_inconclusive"
            );
            assert_eq!(
                report["case_or_alert_assessment"]["supporting_evidence"][0]["review_state"],
                "exact_ser_rechecked"
            );
            assert_eq!(
                report["case_or_alert_assessment"]["supporting_evidence"][1]["review_state"],
                "no_exact_ser_review"
            );
            assert_eq!(report["freshness"], "retained_observation_only");
            assert_eq!(report["native_ai_field"], false);
            assert_eq!(report["original_event_coverage"], "unverified");
            assert!(!report.to_string().contains("investigation_reasoning"));
            assert!(!report.to_string().contains("fixture_source"));
            let reopen = workers
                .native_soc_reviewed_handoff_readback(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &handoff,
                    bounds(),
                )
                .await;
            assert_eq!(reopen["status"], "OK", "{reopen}");
            assert_eq!(reopen["data"]["verification"], "retained_handoff_matched");
            assert_eq!(reopen["data"]["exact_ser_rechecked_count"], 1);
            assert_eq!(reopen["data"]["references_without_exact_ser_count"], 1);
            let wrong_handoff = crate::native::AnalysisSource {
                id: handoff.id,
                sha256: sealed_receipt.sha256,
            };
            assert_eq!(
                workers
                    .native_soc_reviewed_handoff_readback(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &wrong_handoff,
                        bounds()
                    )
                    .await,
                json!({"status":"ARTIFACT_UNAVAILABLE"})
            );
            writeln!(fixture.0.stdin.as_mut().unwrap(), "investigation-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let handoff_after: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(handoff_before, handoff_after);
            assert_eq!(handoff_after["effects"], 0);
            // Keep the preceding fixture's exact artifact-count assertions:
            // release this fixture's additional handoff chain after verifying it.
            let review_transport = workers.pin_native(&scope, &id).await.unwrap();
            let review_store = review_transport.artifacts().await.unwrap();
            for artifact in [&handoff, &sealed_receipt, &summary_receipt] {
                review_store.lock().unwrap().discard(artifact.id);
            }
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: result["data"]["id"].as_str().unwrap().to_owned(),
                            options: reach_artifact::ReadOptions {
                                offset: Some(0),
                                ..Default::default()
                            },
                        },
                    )
                    .await
            else {
                panic!("missing assessment artifact");
            };
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                result["data"]["sha256"].as_str().unwrap()
            );
            let admitted: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(admitted["format"], "reach-native-soc-analysis-v1");
            assert_eq!(admitted["source_artifacts"][0]["id"], source.id);
            assert_eq!(admitted["source_artifacts"].as_array().unwrap().len(), 3);
            assert_eq!(
                admitted["source_artifacts"][2]["documents"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            assert_eq!(admitted["evidence_inventory"]["supporting_source_count"], 2);
            let references = &admitted["evidence_inventory"]["original_references"];
            assert_eq!(references["ser_source_count"], 1);
            assert_eq!(references["projected_alert_count"], 1);
            assert_eq!(references["original_event_coverage"], "unverified");
            let observation = &admitted["evidence_inventory"]["associated_alert_observations"][0];
            assert_eq!(references["items"][0]["alert"], observation["alert"]);
            assert_eq!(
                references["items"][0]["source_result_sha256"],
                observation["source_result_sha256"]
            );
            assert_eq!(
                references["items"][0]["native_source_sha256"],
                observation["native_source_sha256"]
            );
            assert_eq!(admitted["coverage"]["native_source_alert_count"], 1);
            assert_eq!(
                admitted["evidence_inventory"]["indexes"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            let denied = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &source,
                    &[supporting.clone(), extra.clone()],
                    &raw,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "INVALID_INPUT", "{denied}");
            assert_eq!(admitted["execution_authority"], "unverified");
            assert_eq!(admitted["coverage"]["completeness"], "unverified");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing analysis list");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 5);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["effects"], 0);
            // The external-agent assessment is also the source for an inert
            // standalone alert writeback manifest. Verify original artifact
            // bytes, exact reference, source fidelity and zero DP effects.
            let alert_receipt = crate::native::AnalysisSource {
                id: result["data"]["id"].as_str().unwrap(),
                sha256: result["data"]["sha256"].as_str().unwrap(),
            };
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode batch-source-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"batch-source-drift"})
            );
            let denied = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &alert_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing source-drift list");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 5);
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );
            let alert_manifest = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &alert_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(alert_manifest["status"], "OK", "{alert_manifest}");
            let read_manifest = |artifact_id: String| {
                workers.artifact(
                    member,
                    &scope.work,
                    &id,
                    ArtifactOp::Read {
                        id: artifact_id,
                        options: reach_artifact::ReadOptions {
                            offset: Some(0),
                            ..Default::default()
                        },
                    },
                )
            };
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                read_manifest(alert_manifest["data"]["id"].as_str().unwrap().to_owned()).await
            else {
                panic!("missing standalone alert manifest");
            };
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                alert_manifest["data"]["sha256"].as_str().unwrap()
            );
            let manifest: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                manifest["format"],
                "reach-native-soc-alert-comment-plans-v1"
            );
            assert_eq!(
                manifest["analysis_artifact"]["sha256"],
                alert_receipt.sha256
            );
            assert_eq!(manifest["source_operation"], "internal.soc.selected_alert");
            assert_eq!(manifest["source_parameters"]["include_source"], true);
            assert_eq!(manifest["selected_tenant_id"], "tenant-a");
            assert_eq!(manifest["prepared_count"], 1);
            assert_eq!(manifest["reported_count"], 1);
            assert_eq!(manifest["items"][0]["alert"], reference);
            assert_eq!(manifest["items"][0]["native_source_observed"], true);
            assert_eq!(manifest["items"][0]["effect"], "none");
            assert_eq!(manifest["effect"], "none");
            assert_eq!(manifest["wire_contract"], "unverified");
            assert_eq!(manifest["native_ai_field"], false);
            let plan_receipt = crate::native::AnalysisSource {
                id: alert_manifest["data"]["id"].as_str().unwrap(),
                sha256: alert_manifest["data"]["sha256"].as_str().unwrap(),
            };
            let observed_id = reference["id"].as_str().unwrap();
            let observed_index = reference["index"].as_str().unwrap();
            let exact = json!({"comment_time":1700000000000u64,"comment_user":"fixture-analyst","comment":manifest["items"][0]["comment"]});
            let unrelated = json!({"comment_time":1700000000001u64,"comment_user":"fixture-analyst","comment":"Existing unrelated note"});
            let check_observation = || {
                workers.native_soc_alert_comment_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &plan_receipt,
                    observed_id,
                    observed_index,
                    bounds(),
                )
            };
            for (rows, state, count) in [
                (Value::Null, "not_returned", Value::Null),
                (json!([unrelated]), "not_observed", json!(0)),
                (json!([unrelated, exact]), "observed_exact_once", json!(1)),
                (json!([exact, exact]), "ambiguous_duplicate", json!(2)),
                (
                    json!([{"comment":exact["comment"]}]),
                    "UPSTREAM_ERROR",
                    Value::Null,
                ),
            ] {
                writeln!(fixture.0.stdin.as_mut().unwrap(), "alert-readback {rows}").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"ready":true})
                );
                let result = check_observation().await;
                if state == "UPSTREAM_ERROR" {
                    assert_eq!(result, json!({"status":"UPSTREAM_ERROR"}), "{result}");
                } else {
                    assert_eq!(result["status"], "OK", "{result}");
                    assert_eq!(result["data"]["observation"], state, "{result}");
                    assert_eq!(result["data"]["exact_match_count"], count);
                    assert_eq!(result["data"]["effect"], "none");
                    assert_eq!(result["data"]["wire_contract"], "unverified");
                    assert!(!result.to_string().contains("Existing unrelated note"));
                    assert!(result["data"].get("comment").is_none());
                }
            }
            writeln!(fixture.0.stdin.as_mut().unwrap(), "alert-readback null").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"ready":true})
            );
            let bad = crate::native::AnalysisSource {
                id: plan_receipt.id,
                sha256: &"0".repeat(64),
            };
            let result = workers
                .native_soc_alert_comment_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &bad,
                    observed_id,
                    observed_index,
                    bounds(),
                )
                .await;
            assert_eq!(result, json!({"status":"ARTIFACT_UNAVAILABLE"}));
            let result = workers
                .native_soc_alert_comment_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-b",
                    &plan_receipt,
                    observed_id,
                    observed_index,
                    bounds(),
                )
                .await;
            assert_eq!(result, json!({"status":"FORBIDDEN"}));
            let result = workers
                .native_soc_alert_comment_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &plan_receipt,
                    "unrelated",
                    observed_index,
                    bounds(),
                )
                .await;
            assert_eq!(result, json!({"status":"NOT_OBSERVED"}));
            eprintln!("ALERT_COMMENT_READBACK absent, unmatched, exact once, duplicate, malformed, wrong receipt/tenant/object refused; read-only");
            // Test-only two-plan manifest uses the same trusted storage path,
            // with another exact, independently served synthetic SER reference.
            // No production path accepts external plan bytes.
            let second_id = "report-tenant-a-0-1";
            let second_index = "aella-ser-fixture-other";
            let second_comment=format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {}\nAlert: {second_index}/{second_id}\nFixture second note",alert_receipt.sha256);
            let mut multi = manifest.clone();
            multi["items"].as_array_mut().unwrap().push(json!({"alert":{"id":second_id,"index":second_index},"status":"PREPARED","comment":second_comment,"effect":"none"}));
            multi["prepared_count"] = json!(2);
            multi["items"].as_array_mut().unwrap().insert(
                1,
                json!({
                "alert":{"id":"unclassified-fixture","index":observed_index},
                "status":"UNCLASSIFIED","effect":"none"}),
            );
            multi["items"].as_array_mut().unwrap().push(json!({
                "alert":{"id":"oversize-fixture","index":observed_index},
                "status":"COMMENT_TOO_LARGE","effect":"none"}));
            multi["unclassified_count"] = json!(1);
            multi["oversize_count"] = json!(1);
            multi["reported_count"] = json!(4);
            let transport = workers.pin_native(&scope, &id).await.unwrap();
            let store = transport.artifacts().await.unwrap();
            let stored = store
                .lock()
                .unwrap()
                .store_generated_json(&multi, || Ok(()));
            assert_eq!(stored.status, "OK");
            let stored = stored.data.unwrap();
            let receipt = crate::native::AnalysisSource {
                id: stored["id"].as_str().unwrap(),
                sha256: stored["sha256"].as_str().unwrap(),
            };
            drop(transport);
            let refs = [(observed_id, observed_index), (second_id, second_index)];
            let both = json!([exact,{"comment_time":1700000000002u64,"comment_user":"fixture-analyst","comment":second_comment}]);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "alert-readback {both}").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let v = workers
                .native_soc_alert_comments_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &receipt,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(v["status"], "OK", "{v}");
            assert_eq!(v["data"]["requested_count"], 2);
            assert_eq!(v["data"]["observed_exact_once_count"], 2);
            assert_eq!(v["data"]["read_error_count"], 0);
            assert_eq!(v["data"]["items"][0]["data"]["alert"], reference);
            assert_eq!(v["data"]["items"][1]["data"]["alert"]["id"], second_id);
            assert!(!v.to_string().contains("Fixture second note"));
            let review = workers
                .native_soc_alert_comments_review_page(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &plan_receipt,
                    0,
                    16,
                    bounds(),
                )
                .await;
            assert_eq!(review["status"], "OK", "{review}");
            assert_eq!(review["data"]["requested_count"], 1);
            assert_eq!(review["data"]["observed_exact_once_count"], 1);
            assert!(review["data"]["manifest_page"]["next_prepared_offset"].is_null());
            for (offset, next, key) in [(0, json!(1), observed_id), (1, Value::Null, second_id)] {
                let v = workers
                    .native_soc_alert_comments_review_page(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &receipt,
                        offset,
                        1,
                        bounds(),
                    )
                    .await;
                assert_eq!(v["status"], "OK", "{v}");
                assert_eq!(
                    v["data"]["manifest_page"],
                    json!({
                        "prepared_count":2,"unclassified_count":1,"oversize_count":1,
                        "prepared_offset":offset,"next_prepared_offset":next,
                        "prior_pages_observed":"unverified","snapshot":"non_atomic"
                    })
                );
                assert_eq!(v["data"]["requested_count"], 1);
                assert_eq!(v["data"]["observed_exact_once_count"], 1);
                assert_eq!(v["data"]["items"][0]["data"]["alert"]["id"], key);
                assert!(!v.to_string().contains("Fixture second note"));
            }
            for (offset, limit) in [(2, 1), (0, 0), (0, 17), (1001, 1)] {
                let v = workers
                    .native_soc_alert_comments_review_page(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &receipt,
                        offset,
                        limit,
                        bounds(),
                    )
                    .await;
                assert_eq!(v, json!({"status":"INVALID_INPUT"}));
            }
            // Distinguish a local failure from loss of the authenticated
            // allocation. Do not attribute a successful first observation
            // to the second object, or return it after a global denial.
            for (mode, status) in [
                ("batch-comment-missing", "NOT_OBSERVED"),
                ("batch-comment-malformed", "UPSTREAM_ERROR"),
                ("batch-comment-limit", "LIMIT_EXCEEDED"),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "investigation-mode {mode}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"mode":mode})
                );
                let v = workers
                    .native_soc_alert_comments_observe(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &receipt,
                        &refs,
                        bounds(),
                    )
                    .await;
                assert_eq!(v["status"], "OK", "{mode}: {v}");
                assert_eq!(v["data"]["requested_count"], 2);
                assert_eq!(v["data"]["observed_exact_once_count"], 1);
                assert_eq!(v["data"]["read_error_count"], 1);
                assert_eq!(
                    v["data"]["items"][0]["data"]["observation"],
                    "observed_exact_once"
                );
                assert_eq!(
                    v["data"]["items"][1],
                    json!({"status":status,"alert":{"id":second_id,"index":second_index}}),
                    "{mode}: {v}"
                );
                assert!(!v.to_string().contains("Fixture second note"));
                eprintln!("ALERT_COMMENT_BATCH_MIXED {mode}: {status}");
            }
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );

            let v = workers
                .native_soc_alert_comments_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &receipt,
                    &[refs[0], refs[0]],
                    bounds(),
                )
                .await;
            assert_eq!(v, json!({"status":"INVALID_INPUT"}));
            let v = workers
                .native_soc_alert_comments_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &receipt,
                    &[refs[0], ("unknown", second_index)],
                    bounds(),
                )
                .await;
            assert_eq!(v, json!({"status":"NOT_OBSERVED"}));
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode batch-foreign"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let v = workers
                .native_soc_alert_comments_observe(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &receipt,
                    &refs,
                    bounds(),
                )
                .await;
            assert_eq!(v, json!({"status":"FORBIDDEN"}), "{v}");
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            writeln!(fixture.0.stdin.as_mut().unwrap(), "alert-readback null").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            // Remove only this test-created artifact; production retention is unchanged.
            store
                .lock()
                .unwrap()
                .discard(stored["id"].as_str().unwrap());
            eprintln!("ALERT_COMMENT_BATCH two exact refs, duplicate/unknown refused, late foreign refused without partial data");
            let rejected = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-b",
                    &alert_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(rejected["status"], "FORBIDDEN", "{rejected}");
            let wrong_hash = crate::native::AnalysisSource {
                id: alert_receipt.id,
                sha256: &"0".repeat(64),
            };
            let rejected = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &wrong_hash,
                    bounds(),
                )
                .await;
            assert_eq!(rejected["status"], "ARTIFACT_UNAVAILABLE", "{rejected}");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing manifest list");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 6);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["effects"], 0);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"case-comment-fixture\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"ready":true})
            );
            let evidence = workers
                .native_soc_case_evidence(&scope, &id, &page, "tenant-a", "case-tenant-a", bounds())
                .await;
            assert_eq!(evidence["status"], "OK", "{evidence}");
            assert_eq!(evidence["data"]["native_source_coverage"], "count_matched");
            assert_eq!(evidence["data"]["source_document_count"], 1);
            let inventory = &evidence["data"]["target_receipt"];
            let bundle = &evidence["data"]["source_receipts"][0];
            assert_eq!(bundle["source_page_count"], 1);
            assert!(bundle["next_offset"].is_null());
            let case_source = crate::native::AnalysisSource {
                id: inventory["id"].as_str().unwrap(),
                sha256: inventory["sha256"].as_str().unwrap(),
            };
            let bundle_receipt = crate::native::AnalysisSource {
                id: bundle["id"].as_str().unwrap(),
                sha256: bundle["sha256"].as_str().unwrap(),
            };
            let denied = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_source,
                    Some(&bundle_receipt),
                    &[],
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "NOT_OBSERVED", "{denied}");
            let denied = workers
                .native_soc_receipt_followup(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_source,
                    Some(&supporting),
                    &[],
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let mut case_analysis = analysis.clone();
            case_analysis["target"] = json!({"kind":"case","id":"case-tenant-a"});
            case_analysis["assessment"]["supporting_evidence"] = json!([reference]);
            case_analysis["alerts"] =
                json!([{"alert":reference,"assessment":case_analysis["assessment"]}]);
            case_analysis["analysis_timestamp_ms"] = json!(crate::now());
            let case_result = workers
                .native_soc_analysis_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_source,
                    std::slice::from_ref(&bundle_receipt),
                    &serde_json::to_vec(&case_analysis).unwrap(),
                    bounds(),
                )
                .await;
            assert_eq!(case_result["status"], "OK", "{case_result}");
            let case_receipt = crate::native::AnalysisSource {
                id: case_result["data"]["id"].as_str().unwrap(),
                sha256: case_result["data"]["sha256"].as_str().unwrap(),
            };
            let reviewed = workers
                .native_soc_analysis_review(&scope, &id, &page, "tenant-a", &case_receipt, bounds())
                .await;
            assert_eq!(reviewed["status"], "OK", "{reviewed}");
            assert_eq!(reviewed["data"]["exact_ser_rechecked_count"], 1);
            assert_eq!(reviewed["data"]["snapshot"], "non_atomic");
            let wrong = crate::native::AnalysisSource {
                id: case_receipt.id,
                sha256: &"0".repeat(64),
            };
            let rejected = workers
                .native_soc_analysis_review(&scope, &id, &page, "tenant-a", &wrong, bounds())
                .await;
            assert_eq!(rejected, json!({"status":"ARTIFACT_UNAVAILABLE"}));
            let rejected = workers
                .native_soc_analysis_review(&scope, &id, &page, "tenant-b", &case_receipt, bounds())
                .await;
            assert_eq!(rejected, json!({"status":"FORBIDDEN"}));
            // A source-only change is invisible to the minimal Case
            // inventory; reject both the Case effect and Alert preparation.
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode source-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"source-drift"})
            );
            let drift = workers
                .native_soc_analysis_review(&scope, &id, &page, "tenant-a", &case_receipt, bounds())
                .await;
            assert_eq!(drift, json!({"status":"REVISION_CHANGED"}));
            let denied = workers
                .native_soc_case_comment_preview(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let denied = workers
                .execute_native_soc_case_comment(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    Uuid::new_v4(),
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let denied = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing case source-drift list");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 9);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "investigation-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["effects"], 0);
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode normal"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );
            // A Case assessment projects each observed Alert independently
            // without converting the external classification into a DP field.
            let case_manifest = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(case_manifest["status"], "OK", "{case_manifest}");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                read_manifest(case_manifest["data"]["id"].as_str().unwrap().to_owned()).await
            else {
                panic!("missing Case alert manifest");
            };
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                case_manifest["data"]["sha256"].as_str().unwrap()
            );
            let manifest: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                manifest["source_operation"],
                "internal.soc.selected_case_inventory"
            );
            assert_eq!(manifest["source_parameters"]["id"], "case-tenant-a");
            assert_eq!(manifest["analysis_artifact"]["sha256"], case_receipt.sha256);
            assert_eq!(manifest["prepared_count"], 1);
            assert_eq!(manifest["oversize_count"], 0);
            assert_eq!(manifest["unclassified_count"], 0);
            assert_eq!(manifest["items"][0]["alert"], reference);
            assert_eq!(manifest["items"][0]["native_source_observed"], true);
            assert_eq!(manifest["effect"], "none");
            // Change only the fixture's observed case association. The
            // manifest must fail closed and must not leave another artifact.
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-mode missing-relation\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"missing-relation"})
            );
            let denied = workers
                .native_soc_alert_comment_plans(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(denied["status"], "REVISION_CHANGED", "{denied}");
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing post-rejection list");
            };
            assert_eq!(
                list.data.unwrap()["artifacts"].as_array().unwrap().len(),
                10
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-mode normal\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"normal"})
            );
            let preview = workers
                .native_soc_case_comment_preview(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(preview["status"], "OK", "{preview}");
            assert_eq!(preview["data"]["effect"], "none");
            assert_eq!(preview["data"]["parameters"]["id"], "case-tenant-a");
            assert_eq!(preview["data"]["native_ai_field"], false);
            assert!(preview["data"]["parameters"]["comment"]
                .as_str()
                .unwrap()
                .contains("Native JSON source coverage: 1 of 1 reported; count_matched"));
            assert_eq!(
                preview["data"]["analysis_artifact"]["sha256"],
                case_receipt.sha256
            );
            let wrong = workers
                .native_soc_case_comment_preview(
                    &scope,
                    &id,
                    &page,
                    "tenant-b",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(wrong["status"], "FORBIDDEN", "{wrong}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"investigation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["effects"], 0);
            // Exercise the whole private writeback path on this isolated
            // HTTPS fixture, not an actual DP. The prior preview is inert.
            let plan = workers
                .native_soc_case_comment_write_plan(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    bounds(),
                )
                .await;
            assert_eq!(plan["status"], "OK", "{plan}");
            assert_eq!(plan["data"]["effect"], "none");
            assert_eq!(
                plan["data"]["worker_plan"]["body"],
                json!({"comment":preview["data"]["parameters"]["comment"]})
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"case-comment-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let before: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(before["writes"], 0);
            assert_eq!(before["effects"], 0);
            assert_eq!(before["comments"].as_array().unwrap().len(), 1);
            let comment_request = Uuid::new_v4();
            let answer = workers
                .execute_native_soc_case_comment(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    comment_request,
                    bounds(),
                )
                .await;
            assert_eq!(
                answer,
                json!({"status":"VERIFIED","data":{"id":"fixture-ai-comment","other_comments_unchanged":true}})
            );
            assert!(workers
                .native_schedule_receipt(&scope, &id, comment_request)
                .await
                .is_some());
            let replay = workers
                .execute_native_soc_case_comment(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    comment_request,
                    bounds(),
                )
                .await;
            assert!(
                matches!(
                    replay["status"].as_str(),
                    Some("CONFLICT" | "REQUEST_ID_IN_USE")
                ),
                "{replay}"
            );
            let fresh = workers
                .execute_native_soc_case_comment(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &case_receipt,
                    Uuid::new_v4(),
                    bounds(),
                )
                .await;
            assert_eq!(fresh["status"], "CONFLICT", "{fresh}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"case-comment-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let after: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(after["writes"], 1);
            assert_eq!(after["effects"], 1);
            assert_eq!(after["comments"].as_array().unwrap().len(), 2);
            assert_eq!(after["comments"][0], before["comments"][0]);
            assert_eq!(
                after["comments"][1]["comment"],
                preview["data"]["parameters"]["comment"]
            );
            assert_eq!(after["comments"][1]["user"], "fixture-user");
            // A completed request cannot be re-entered by the Case batch. Asking for
            // its outcome says that it was verified. Neither may add an effect or
            // replay a mutation.
            let used = [(
                comment_request,
                "case-tenant-a",
                crate::native::AnalysisSource {
                    id: case_receipt.id,
                    sha256: case_receipt.sha256,
                },
            )];
            let rerun = workers
                .native_soc_comment_batch(&scope, &id, &page, "tenant-a", &used, false, bounds())
                .await;
            assert_eq!(rerun["status"], "REQUEST_ID_IN_USE", "{rerun}");
            let recovered = workers
                .native_soc_comment_batch(&scope, &id, &page, "tenant-a", &used, true, bounds())
                .await;
            assert_eq!(
                recovered["data"]["items"][0]["status"], "VERIFIED",
                "{recovered}"
            );
            assert_eq!(recovered["data"]["recovery_only"], true, "{recovered}");
            assert_eq!(
                recovered["data"]["items"][0]["replay"], false,
                "{recovered}"
            );
            assert_eq!(recovered["data"]["native_verdict"], false, "{recovered}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"case-comment-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let unchanged: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(unchanged["writes"], 1);
            assert_eq!(unchanged["effects"], 1);
            // Authentication loss is terminal for the current browser
            // binding. Run this scenario after every other authenticated
            // observation and writeback regression, not before them.
            let stored = store
                .lock()
                .unwrap()
                .store_generated_json(&multi, || Ok(()));
            assert_eq!(stored.status, "OK");
            let stored = stored.data.unwrap();
            let receipt = crate::native::AnalysisSource {
                id: stored["id"].as_str().unwrap(),
                sha256: stored["sha256"].as_str().unwrap(),
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "alert-readback {both}").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"ready":true})
            );
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "investigation-mode batch-comment-auth"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"mode":"batch-comment-auth"})
            );
            let v = workers
                .native_soc_alert_comments_review_page(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &receipt,
                    0,
                    16,
                    bounds(),
                )
                .await;
            assert_eq!(v, json!({"status":"AUTH_REQUIRED"}), "{v}");
            store
                .lock()
                .unwrap()
                .discard(stored["id"].as_str().unwrap());
            eprintln!("ALERT_COMMENT_BATCH_MIXED batch-comment-auth: AUTH_REQUIRED; terminal scenario, no partial data");
            eprintln!("SELECTED_INVESTIGATION two scoped reads, 52 retained rows each, artifact {total} bytes; private root Case comment exact one effect and preserved note");
            return;
        }
        if ath_observation {
            let watcher = "aaaaaaaaaaaaaaaaaaaaaaaa";
            let baseline = workers
                .native_ath_lifecycle_observation(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    Ok(watcher),
                    bounds(),
                )
                .await;
            assert_eq!(baseline["status"], "OK", "{baseline}");
            let receipt = crate::native::AnalysisSource {
                id: baseline["data"]["id"].as_str().unwrap(),
                sha256: baseline["data"]["sha256"].as_str().unwrap(),
            };
            let compare = || {
                workers.native_ath_lifecycle_observation(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    Err(&receipt),
                    bounds(),
                )
            };
            let v = compare().await;
            assert_eq!(v["status"], "OK", "{v}");
            assert_eq!(v["data"]["definition_revision_changed"], false);
            assert_eq!(
                v["data"]["history_observations"],
                json!({
                    "baseline_count":3,"current_count":3,"added_to_observation_count":0,
                    "no_longer_in_observation_count":0,"changed_observation_count":0
                })
            );
            let stable = workers
                .native_ath_lifecycle_observation(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    Ok(watcher),
                    bounds(),
                )
                .await;
            assert_eq!(stable["status"], "OK", "{stable}");
            let stable_receipt = crate::native::AnalysisSource {
                id: stable["data"]["id"].as_str().unwrap(),
                sha256: stable["data"]["sha256"].as_str().unwrap(),
            };
            let wrong = crate::native::AnalysisSource {
                id: receipt.id,
                sha256: &"0".repeat(64),
            };
            assert_eq!(
                workers
                    .native_ath_lifecycle_observation(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        Err(&wrong),
                        bounds()
                    )
                    .await,
                json!({"status":"ARTIFACT_UNAVAILABLE"})
            );
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            assert_eq!(
                workers
                    .native_ath_lifecycle_observation(
                        peer,
                        &id,
                        peer_page,
                        "tenant-b",
                        Err(&receipt),
                        bounds()
                    )
                    .await,
                json!({"status":"ARTIFACT_UNAVAILABLE"})
            );
            writeln!(fixture.0.stdin.as_mut().unwrap(), "ath-observation-changed").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"ready":true})
            );
            let v = compare().await;
            assert_eq!(v["status"], "OK", "{v}");
            assert_eq!(v["data"]["definition_revision_changed"], true);
            assert_eq!(v["data"]["active_changed"], true);
            assert_eq!(
                v["data"]["query_observations"]["changed_observation_count"],
                1
            );
            assert_eq!(
                v["data"]["history_observations"],
                json!({
                    "baseline_count":3,"current_count":3,"added_to_observation_count":1,
                    "no_longer_in_observation_count":1,"changed_observation_count":1
                })
            );
            assert_eq!(v["data"]["attribution"], "unverified");
            assert_eq!(v["data"]["effect"], "none");
            assert!(!v.to_string().contains("run_id"));
            let latest = workers
                .native_ath_lifecycle_observation(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    Ok(watcher),
                    bounds(),
                )
                .await;
            assert_eq!(latest["status"], "OK", "{latest}");
            let latest_receipt = crate::native::AnalysisSource {
                id: latest["data"]["id"].as_str().unwrap(),
                sha256: latest["data"]["sha256"].as_str().unwrap(),
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let before: Value = serde_json::from_str(&line).unwrap();
            for (bad, code) in [
                (
                    vec![latest_receipt.clone(), receipt.clone()],
                    "INVALID_INPUT",
                ),
                (vec![receipt.clone(), receipt.clone()], "INVALID_INPUT"),
                (
                    vec![wrong.clone(), latest_receipt.clone()],
                    "ARTIFACT_UNAVAILABLE",
                ),
            ] {
                assert_eq!(
                    workers
                        .native_ath_lifecycle_continuity(
                            &scope,
                            &id,
                            &page,
                            "tenant-a",
                            &bad,
                            bounds()
                        )
                        .await,
                    json!({"status":code})
                );
            }
            assert_eq!(
                workers
                    .native_ath_lifecycle_continuity(
                        peer,
                        &id,
                        peer_page,
                        "tenant-b",
                        &[receipt.clone(), latest_receipt.clone()],
                        bounds()
                    )
                    .await,
                json!({"status":"ARTIFACT_UNAVAILABLE"})
            );
            let report = workers
                .native_ath_lifecycle_continuity(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &[receipt.clone(), stable_receipt, latest_receipt],
                    bounds(),
                )
                .await;
            assert_eq!(report["status"], "OK", "{report}");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: report["data"]["id"].as_str().unwrap().into(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("continuity report missing")
            };
            use sha2::{Digest, Sha256};
            assert_eq!(
                report["data"]["sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
            let data: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(data["observation_receipts"].as_array().unwrap().len(), 3);
            assert_eq!(data["transitions"].as_array().unwrap().len(), 2);
            assert_eq!(data["definition_change_boundary_count"], 1);
            assert_eq!(data["history_insufficient_boundary_count"], 0);
            assert_eq!(data["transitions"][0]["definition_revision_changed"], false);
            assert_eq!(data["transitions"][1]["active_changed"], true);
            assert_eq!(
                data["transitions"][1]["history_by_kind"]["scheduled"],
                json!({
                    "baseline_count":3,"current_count":3,"added_to_observation_count":1,
                    "no_longer_in_observation_count":1,"changed_observation_count":1
                })
            );
            assert_eq!(
                data["transitions"][1]["history_by_kind"]["manual"]["current_count"],
                0
            );
            assert_eq!(data["upstream_rechecked"], false);
            assert_eq!(data["attribution"], "unverified");
            assert!(!data.to_string().contains("run_id"));
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let after: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(before, after);
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "selected-history-foreign"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"ready":true})
            );
            assert_eq!(compare().await, json!({"status":"FORBIDDEN"}));
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["historyReads"], json!(vec!["tenant-a"; 6]));
            assert_eq!(counts["effects"], 0);
            let missing = "ffffffffffffffffffffffff";
            let owned = "bbbbbbbbbbbbbbbbbbbbbbbb";
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-history-normal").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                workers
                    .native_ath_readiness_observation(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &[watcher, watcher],
                        bounds()
                    )
                    .await,
                json!({"status":"INVALID_INPUT"})
            );
            let readiness = workers
                .native_ath_readiness_observation(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &[watcher, owned, missing],
                    bounds(),
                )
                .await;
            assert_eq!(readiness["status"], "OK", "{readiness}");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: readiness["data"]["id"].as_str().unwrap().into(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("readiness handoff missing");
            };
            assert_eq!(
                readiness["data"]["sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["requested_count"], 3);
            assert_eq!(v["observed_count"], 2);
            assert_eq!(v["not_observed_count"], 1);
            assert_eq!(v["shared_count"], 1);
            assert_eq!(v["selected_count"], 1);
            assert_eq!(v["unobserved_dependency_references"], 1);
            assert_eq!(v["watchers"][0]["visible_scheduled_rows"], 3);
            assert_eq!(v["watchers"][1]["visible_scheduled_rows"], Value::Null);
            assert_eq!(v["watchers"][2]["watcher_id"], missing);
            assert_eq!(v["execution_authority"], "unverified");
            assert_eq!(v["effect"], "none");
            assert!(!v.to_string().contains("run_id"));
            assert!(!v.to_string().contains("embedded_conditions"));
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("readiness list missing");
            };
            let saved_count = list.data.unwrap()["artifacts"].as_array().unwrap().len();
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "selected-history-foreign"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                workers
                    .native_ath_readiness_observation(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &[owned, watcher],
                        bounds()
                    )
                    .await,
                json!({"status":"FORBIDDEN"})
            );
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("readiness list missing after refusal");
            };
            assert_eq!(
                list.data.unwrap()["artifacts"].as_array().unwrap().len(),
                saved_count
            );
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["effects"], 0);
            return;
        }
        if report_period {
            let collection = |start, end, score| {
                workers.native_soc_selected_report_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    start,
                    end,
                    Some(score),
                    bounds(),
                )
            };
            let first = collection(0, 3600000, 70.0).await;
            let second = collection(3600000, 7200000, 70.0).await;
            let gap = collection(7200000, 10800000, 70.0).await;
            let scored = collection(3600000, 7200000, 71.0).await;
            let over = collection(0, 7200000, 70.0).await;
            writeln!(fixture.0.stdin.as_mut().unwrap(), "report-period-repeat").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let repeated = collection(3600000, 7200000, 70.0).await;
            for r in [&first, &second, &gap, &scored, &over, &repeated] {
                assert_eq!(r["status"], "OK", "{r}");
            }
            fn receipt(v: &Value) -> crate::native::AnalysisSource<'_> {
                crate::native::AnalysisSource {
                    id: v["data"]["id"].as_str().unwrap(),
                    sha256: v["data"]["sha256"].as_str().unwrap(),
                }
            }
            let (first, second) = (receipt(&first), receipt(&second));
            let wrong = crate::native::AnalysisSource {
                id: first.id,
                sha256: second.sha256,
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let upstream_before: Value = serde_json::from_str(&line).unwrap();
            for (bad, error) in [
                (vec![first.clone()], "INVALID_INPUT"),
                (vec![first.clone(), first.clone()], "INVALID_INPUT"),
                (vec![second.clone(), first.clone()], "INVALID_INPUT"),
                (vec![first.clone(), receipt(&gap)], "INVALID_INPUT"),
                (vec![receipt(&over), second.clone()], "INVALID_INPUT"),
                (vec![first.clone(), receipt(&scored)], "INVALID_INPUT"),
                (vec![first.clone(), receipt(&repeated)], "REVISION_CHANGED"),
                (vec![wrong, second.clone()], "ARTIFACT_UNAVAILABLE"),
            ] {
                assert_eq!(
                    workers
                        .native_soc_selected_report_period(
                            &scope,
                            &id,
                            &page,
                            "tenant-a",
                            &bad,
                            bounds()
                        )
                        .await,
                    json!({"status":error})
                );
            }
            let (peer, peer_page) = selected_peer.as_ref().unwrap();
            assert_eq!(
                workers
                    .native_soc_selected_report_period(
                        peer,
                        &id,
                        peer_page,
                        "tenant-b",
                        &[first.clone(), second.clone()],
                        bounds()
                    )
                    .await,
                json!({"status":"ARTIFACT_UNAVAILABLE"})
            );
            let result = workers
                .native_soc_selected_report_period(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &[first.clone(), second.clone()],
                    bounds(),
                )
                .await;
            assert_eq!(result["status"], "OK", "{result}");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: result["data"]["id"].as_str().unwrap().into(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("period report missing")
            };
            use sha2::{Digest, Sha256};
            assert_eq!(
                result["data"]["sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["start"], 0);
            assert_eq!(v["end_exclusive"], 7200000);
            assert_eq!(v["summary"]["rows_retained"], 104);
            assert_eq!(v["summary"]["distinct_keyed_records"], 102);
            assert_eq!(v["summary"]["unkeyed"], 2);
            assert_eq!(v["summary"]["duplicates"], 2);
            assert_eq!(
                v["summary"]["event_types"],
                json!([{"event_type":"fixture-event","count":104}])
            );
            assert_eq!(v["segments"][1]["receipt"]["sha256"], second.sha256);
            assert_eq!(v["coverage"], "unverified");
            assert_eq!(v["effect"], "none");
            assert!(!v.to_string().contains("report-tenant-a"));
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("period list missing")
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 7);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "selected-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let upstream_after: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(upstream_before, upstream_after);
            assert_eq!(upstream_after["effects"], 0);
            let period_receipt = receipt(&result);
            let wrong = crate::native::AnalysisSource {
                id: period_receipt.id,
                sha256: first.sha256,
            };
            let idx = "aella-ser-fixture";
            let one = ("report-tenant-a-0-0", idx);
            let two = ("report-tenant-a-3600000-0", idx);
            for (source, refs, expected) in [
                (
                    &period_receipt,
                    vec![one, ("outside-observed-period", idx)],
                    "NOT_OBSERVED",
                ),
                (&period_receipt, vec![one, one], "INVALID_INPUT"),
                (&wrong, vec![one, two], "ARTIFACT_UNAVAILABLE"),
            ] {
                assert_eq!(
                    workers
                        .native_soc_period_source_batch(
                            &scope,
                            &id,
                            &page,
                            "tenant-a",
                            source,
                            &refs,
                            bounds()
                        )
                        .await,
                    json!({"status":expected})
                );
            }
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "report-period-source-count"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"reads":[],"effects":0})
            );
            let batch = workers
                .native_soc_period_source_batch(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    &period_receipt,
                    &[one, two],
                    bounds(),
                )
                .await;
            assert_eq!(batch["status"], "OK", "{batch}");
            assert_eq!(batch["data"]["source_document_count"], 2);
            assert_eq!(
                batch["data"]["period_receipt"]["sha256"],
                period_receipt.sha256
            );
            assert_eq!(batch["data"]["original_event_coverage"], "unverified");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: batch["data"]["id"].as_str().unwrap().into(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("period source batch missing")
            };
            assert_eq!(
                batch["data"]["sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
            let raw: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(crate::native::valid_ser_source_batch(&raw));
            assert_eq!(raw["pages"][0]["parameters"]["id"], one.0);
            assert_eq!(raw["pages"][1]["parameters"]["id"], two.0);
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "report-period-source-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                workers
                    .native_soc_period_source_batch(
                        &scope,
                        &id,
                        &page,
                        "tenant-a",
                        &period_receipt,
                        &[one, two],
                        bounds()
                    )
                    .await,
                json!({"status":"REVISION_CHANGED"})
            );
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("period source Artifact list missing")
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 8);
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "report-period-source-count"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"reads":[one.0,two.0,one.0,two.0],"effects":0})
            );
            return;
        }
        if selected {
            use crate::native::AthRead;
            let run = |tenant| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedQueries(tenant),
                    bounds(),
                )
            };
            for tenant in ["tenant-a", "tenant-b"] {
                let result = run(tenant).await;
                assert_eq!(result["status"], "OK", "{result}");
                assert_eq!(result["data"]["selected_tenant_id"], tenant);
                assert_eq!(
                    result["data"]["items"],
                    json!([{"id":format!("q-{tenant}"),"name":"Own","scope":"selected"},{"id":"q-shared","name":"Shared","scope":"shared"}])
                );
                assert_eq!(result["data"]["execution_authority"], "unverified");
            }
            assert_eq!(run("all-tenants").await["status"], "INVALID_INPUT");
            assert_eq!(run("missing").await["status"], "FORBIDDEN");
            use crate::native::SocRead;
            let query = |tenant, q| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedQuery { tenant, id: q },
                    bounds(),
                )
            };
            let detail = query("tenant-a", "q-shared").await;
            assert_eq!(detail["status"], "OK", "{detail}");
            assert_eq!(
                detail["data"]["items"],
                json!([{"id":"q-shared","name":"Shared","scope":"shared"}])
            );
            assert_eq!(
                query("tenant-b", "q-tenant-a").await["status"],
                "NOT_OBSERVED"
            );
            let watchers = |tenant| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedWatchers(tenant),
                    bounds(),
                )
            };
            let watcher = |tenant, w| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedWatcher { tenant, id: w },
                    bounds(),
                )
            };
            for (tenant, count) in [("tenant-a", 2), ("tenant-b", 1)] {
                let result = watchers(tenant).await;
                assert_eq!(result["status"], "OK", "{result}");
                assert_eq!(result["data"]["items"].as_array().unwrap().len(), count);
                assert_eq!(result["data"]["items"][0]["scope"], "shared");
                assert_eq!(
                    result["data"]["items"][0]["organization_evidence"],
                    "not_returned"
                );
                assert_eq!(result["data"]["execution_authority"], "unverified");
                if count == 2 {
                    assert_eq!(result["data"]["items"][1]["scope"], "selected");
                    assert_eq!(
                        result["data"]["items"][1]["organization_evidence"],
                        "matched"
                    );
                }
            }
            let w = watcher("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa").await;
            assert_eq!(w["status"], "OK", "{w}");
            assert_eq!(w["data"]["items"][0]["logical_id"], "Shared ATH definition");
            assert_eq!(
                watcher("tenant-b", "bbbbbbbbbbbbbbbbbbbbbbbb").await["status"],
                "NOT_OBSERVED"
            );
            assert_eq!(
                watcher("tenant-a", "cccccccccccccccccccccccc").await["status"],
                "NOT_OBSERVED"
            );
            assert_eq!(
                watcher("tenant-a", "Shared ATH definition").await["status"],
                "INVALID_INPUT"
            );
            let lifecycle = |tenant, w, desired_active, expected_revision| {
                workers.read_native_ath(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    AthRead::SelectedLifecycle {
                        tenant,
                        id: w,
                        desired_active,
                        expected_revision,
                    },
                    bounds(),
                )
            };
            let first = lifecycle("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa", true, None).await;
            assert_eq!(first["status"], "OK", "{first}");
            let d = &first["data"];
            assert_eq!(d["definition"]["scope"], "shared");
            assert_eq!(
                d["definition"]["definition_kind"],
                "single_query_threshold_actionless"
            );
            assert_eq!(d["definition"]["interval_minutes"], 5);
            assert_eq!(d["definition"]["minimum_hits"], 2);
            assert_eq!(d["change_required"], true);
            assert_eq!(d["wire_contract"], "unverified");
            assert_eq!(d["execution_authority"], "unverified");
            assert_eq!(d["queries"][0]["state"], "observed");
            assert_eq!(d["queries"][0]["scope"], "shared");
            assert_eq!(d["history"]["scope"], "shared");
            assert_eq!(d["history"]["attribution"], "unverified");
            assert_eq!(d["history"]["runs"].as_array().unwrap().len(), 3);
            assert_eq!(d["history"]["runs"][0]["kind"], "scheduled");
            assert_eq!(
                d["history"]["runs"][0]["scope_evidence"],
                "history_row_only"
            );
            assert_eq!(
                d["history"]["runs"][0]["stages"],
                json!({"schedule":"success","check":"failure"})
            );
            assert_eq!(
                d["history"]["runs"][0]["run_id_sha256"]
                    .as_str()
                    .unwrap()
                    .len(),
                64
            );
            let pinned = d["definition"]["definition_revision"].as_str().unwrap();
            let confirm =
                lifecycle("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa", false, Some(pinned)).await;
            assert_eq!(confirm["status"], "OK", "{confirm}");
            assert_eq!(confirm["data"]["change_required"], false);
            assert_eq!(confirm["data"]["definition"], d["definition"]);
            assert_eq!(confirm["data"]["history"], d["history"]);
            let stale = "0".repeat(64);
            assert_eq!(
                lifecycle("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa", true, Some(&stale)).await
                    ["status"],
                "REVISION_CHANGED"
            );
            let own = lifecycle("tenant-a", "bbbbbbbbbbbbbbbbbbbbbbbb", true, None).await;
            assert_eq!(own["status"], "OK", "{own}");
            assert_eq!(own["data"]["definition"]["definition_kind"], "unrecognized");
            assert_eq!(
                own["data"]["history"],
                json!({"state":"not_observed","runs":[],"attribution":"unverified","completeness":"unverified"})
            );
            assert_eq!(
                own["data"]["queries"][1],
                json!({"id":"q-missing","state":"not_observed"})
            );
            assert_eq!(
                lifecycle("tenant-b", "bbbbbbbbbbbbbbbbbbbbbbbb", true, None).await["status"],
                "NOT_OBSERVED"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-history-foreign\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            assert_eq!(
                lifecycle("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa", true, None).await["status"],
                "FORBIDDEN"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-history-normal\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-lifecycle-query-drift\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            assert_eq!(
                lifecycle("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa", true, None).await["status"],
                "REVISION_CHANGED"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-watcher-drift\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            assert_eq!(
                watcher("tenant-a", "aaaaaaaaaaaaaaaaaaaaaaaa").await["status"],
                "REVISION_CHANGED"
            );
            let cases = |tenant| {
                workers.read_native_soc(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    SocRead::SelectedCases(tenant),
                    bounds(),
                )
            };
            let case = |tenant, c| {
                workers.read_native_soc(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    SocRead::SelectedCase { tenant, id: c },
                    bounds(),
                )
            };
            for (tenant, org) in [("tenant-a", "not_returned"), ("tenant-b", "matched")] {
                let result = cases(tenant).await;
                assert_eq!(result["status"], "OK", "{result}");
                assert_eq!(result["data"]["observed_count"], 1);
                assert_eq!(result["data"]["coverage"], "tenant_filtered_window");
                assert_eq!(result["data"]["total"], 1);
                assert_eq!(result["data"]["completeness"], "unverified");
                assert_eq!(result["data"]["pagination"], "unstable_snapshot");
                assert_eq!(result["data"]["snapshot"], "non_atomic");
                assert_eq!(result["data"]["items"][0]["cust_id"], tenant);
                assert_eq!(result["data"]["items"][0]["organization_evidence"], org);
                assert!(result["data"].get("reported_total").is_none());
            }
            let a = case("tenant-a", "case-tenant-a").await;
            assert_eq!(a["status"], "OK", "{a}");
            assert_eq!(a["data"]["organization_evidence"], "not_returned");
            assert_eq!(
                case("tenant-b", "case-tenant-a").await["status"],
                "FORBIDDEN"
            );
            assert_eq!(cases("all-tenants").await["status"], "INVALID_INPUT");
            assert_eq!(cases("missing").await["status"], "FORBIDDEN");
            let events = |tenant| {
                workers.read_native_soc(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    SocRead::SelectedEvents {
                        tenant,
                        start: 1000,
                        end: 2000,
                        limit: 5,
                        offset: 0,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
            };
            let alert = |tenant, reference| {
                workers.read_native_soc(
                    for_tenant(tenant).0,
                    &id,
                    for_tenant(tenant).1,
                    SocRead::SelectedAlert {
                        tenant,
                        id: reference,
                        index: "aella-ser-fixture",
                    },
                    bounds(),
                )
            };
            for (tenant, reference) in [
                ("tenant-a", "event-tenant-a"),
                ("tenant-b", "event-tenant-b"),
            ] {
                let e = events(tenant).await;
                assert_eq!(e["status"], "OK", "{e}");
                assert_eq!(e["data"]["items"][0]["tenantid"], tenant);
                assert_eq!(e["data"]["execution_authority"], "unverified");
                let a = alert(tenant, reference).await;
                assert_eq!(a["status"], "OK", "{a}");
                assert_eq!(a["data"]["tenantid"], tenant);
            }
            assert_eq!(events("all-tenants").await["status"], "INVALID_INPUT");
            assert_eq!(events("missing").await["status"], "FORBIDDEN");
            let collection = workers
                .read_native_soc(
                    for_tenant("tenant-b").0,
                    &id,
                    for_tenant("tenant-b").1,
                    SocRead::SelectedCollection {
                        tenant: "tenant-b",
                        start: 0,
                        end: 3599999,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(collection["status"], "OK", "{collection}");
            assert_eq!(collection["data"]["collected"], 52);
            assert_eq!(collection["data"]["duplicates"], 1);
            assert_eq!(collection["data"]["unkeyed"], 1);
            assert_eq!(collection["data"]["timeline_basis"], "retained_rows");
            assert_eq!(
                collection["data"]["timeline"]["items"],
                json!([
              {"minute_start":0,"event_count":1},{"minute_start":60000,"event_count":1},{"minute_start":120000,"event_count":50}])
            );
            let receipt = workers
                .native_soc_selected_report_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    0,
                    7200000,
                    Some(70.0),
                    bounds(),
                )
                .await;
            assert_eq!(receipt["status"], "OK", "{receipt}");
            let metadata = &receipt["data"];
            let artifact_id = metadata["id"].as_str().unwrap().to_owned();
            let total = metadata["bytes"].as_u64().unwrap() as usize;
            let mut bytes = Vec::new();
            while bytes.len() < total {
                let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data {
                    bytes: chunk,
                    range_start,
                    ..
                })) = workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: artifact_id.clone(),
                            options: reach_artifact::ReadOptions {
                                offset: Some(bytes.len() as i64),
                                ..Default::default()
                            },
                        },
                    )
                    .await
                else {
                    panic!("selected report range missing");
                };
                assert_eq!(range_start, Some(bytes.len() as u64));
                assert!(!chunk.is_empty());
                bytes.extend_from_slice(&chunk);
            }
            assert_eq!(bytes.len(), total);
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                metadata["sha256"].as_str().unwrap()
            );
            let evidence: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(evidence["operation"], "internal.soc.selected_report");
            let report = &evidence["result"]["data"];
            assert_eq!(report["selected_tenant_id"], "tenant-a");
            assert_eq!(report["timeline_basis"], "retained_rows");
            assert_eq!(report["summary"]["rows_retained"], 104);
            assert_eq!(report["summary"]["rows_received"], 106);
            assert_eq!(report["summary"]["duplicates"], 2);
            assert_eq!(report["summary"]["unkeyed"], 2);
            assert_eq!(report["summary"]["observed_histogram_sum"], "104");
            assert_eq!(report["coverage"], "unverified");
            assert!(report["windows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|w| w["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r["tenantid"] == "tenant-a")));
            eprintln!(
                "Selected report evidence: {} bytes, 104 retained rows, 4 pages",
                total
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-foreign\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            assert_eq!(run("tenant-a").await["status"], "FORBIDDEN");
            assert_eq!(cases("tenant-b").await["status"], "FORBIDDEN");
            assert_eq!(events("tenant-a").await["status"], "FORBIDDEN");
            let refused = workers
                .native_soc_selected_report_artifact(
                    &scope,
                    &id,
                    &page,
                    "tenant-a",
                    0,
                    7200000,
                    Some(70.0),
                    bounds(),
                )
                .await;
            assert_eq!(refused["status"], "FORBIDDEN", "{refused}");
            assert!(refused.get("data").is_none());
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("selected artifact list missing");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
            assert_eq!(
                alert("tenant-b", "event-tenant-b").await["status"],
                "FORBIDDEN"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"selected-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                counts["requests"],
                json!([
                    "tenant-a", "tenant-b", "tenant-a", "tenant-b", "tenant-a", "tenant-a",
                    "tenant-a", "tenant-a", "tenant-a", "tenant-a", "tenant-a", "tenant-a",
                    "tenant-a"
                ])
            );
            assert_eq!(counts["details"], json!(vec!["q-shared"; 10]));
            assert_eq!(counts["historyReads"], json!(vec!["tenant-a"; 5]));
            assert_eq!(counts["caseReads"], 5);
            assert_eq!(
                counts["watcherPaths"],
                json!([
                    "list",
                    "list",
                    "list",
                    "logical",
                    "list",
                    "list",
                    "list",
                    "logical",
                    "logical",
                    "list",
                    "logical",
                    "logical",
                    "list",
                    "logical",
                    "list",
                    "own-logical",
                    "own-logical",
                    "list",
                    "list",
                    "logical",
                    "list",
                    "logical",
                    "list",
                    "logical"
                ])
            );
            assert_eq!(
                counts["eventRequests"],
                json!([
                    ["tenant-a", "events"],
                    ["tenant-a", "alert"],
                    ["tenant-b", "events"],
                    ["tenant-b", "alert"],
                    ["tenant-a", "events"],
                    ["tenant-b", "alert"]
                ])
            );
            assert_eq!(
                counts["reportRequests"],
                json!([
                    ["tenant-b", 0, 0],
                    ["tenant-b", 0, 50],
                    ["tenant-a", 0, 0],
                    ["tenant-a", 0, 50],
                    ["tenant-a", 3600000, 0],
                    ["tenant-a", 3600000, 50],
                    ["tenant-a", 0, 0],
                    ["tenant-a", 0, 50]
                ])
            );
            assert_eq!(counts["effects"], 0);
            return;
        }
        if historical_comparison {
            use crate::native::{AthRead, PreviewRevision};
            let query = |q| {
                workers.read_native_ath(&scope, &id, &page, AthRead::SavedDefinition(q), bounds())
            };
            let watcher = |w| {
                workers.read_native_ath(&scope, &id, &page, AthRead::WatcherDefinition(w), bounds())
            };
            let q1 = query("query-1").await;
            let q2 = query("query-compare").await;
            let w1 = watcher("watcher-1").await;
            let w2 = watcher("watcher-compare").await;
            for v in [&q1, &q2, &w1, &w2] {
                assert_eq!(v["status"], "OK", "{v}");
            }
            let q1 = q1["data"]["definition_revision"].as_str().unwrap();
            let q2 = q2["data"]["definition_revision"].as_str().unwrap();
            let w1 = w1["data"]["definition_revision"].as_str().unwrap();
            let w2 = w2["data"]["definition_revision"].as_str().unwrap();
            let windows = [(1000, 2000), (3000, 4000)];
            let baseline = |ath| PreviewRevision {
                id: if ath { "watcher-1" } else { "query-1" },
                query: q1,
                definition: ath.then_some(w1),
                profile: None,
            };
            let candidate = |ath| PreviewRevision {
                id: if ath {
                    "watcher-compare"
                } else {
                    "query-compare"
                },
                query: q2,
                definition: ath.then_some(w2),
                profile: None,
            };
            assert_eq!(
                workers
                    .native_ath_historical_compare(
                        &scope,
                        &id,
                        &page,
                        baseline(false),
                        candidate(true),
                        &windows,
                        bounds()
                    )
                    .await,
                json!({"status":"INVALID_INPUT"})
            );
            assert_eq!(
                workers
                    .native_ath_historical_compare(
                        &scope,
                        &id,
                        &page,
                        baseline(false),
                        baseline(false),
                        &windows,
                        bounds()
                    )
                    .await,
                json!({"status":"INVALID_INPUT"})
            );
            let both = |ath| {
                workers.native_ath_historical_compare(
                    &scope,
                    &id,
                    &page,
                    baseline(ath),
                    candidate(ath),
                    &windows,
                    bounds(),
                )
            };
            writeln!(fixture.0.stdin.as_mut().unwrap(), "preview-compare-normal").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            for ath in [false, true] {
                let reply = both(ath).await;
                assert_eq!(reply["status"], "OK", "{reply}");
                let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                    workers
                        .artifact(
                            member,
                            &scope.work,
                            &id,
                            ArtifactOp::Read {
                                id: reply["data"]["id"].as_str().unwrap().to_owned(),
                                options: reach_artifact::ReadOptions::default(),
                            },
                        )
                        .await
                else {
                    panic!("missing comparison artifact")
                };
                use sha2::{Digest, Sha256};
                assert_eq!(
                    reply["data"]["sha256"],
                    format!("{:x}", Sha256::digest(&bytes))
                );
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(v["windows"][0]["reported_count_delta"], -2);
                assert_eq!(v["windows"][1]["reported_count_delta"], 2);
                assert_eq!(
                    v["windows"][0]["baseline_threshold_met"],
                    if ath { json!(true) } else { Value::Null }
                );
                assert_eq!(
                    v["windows"][1]["candidate_threshold_met"],
                    if ath { json!(true) } else { Value::Null }
                );
                assert_eq!(v["event_overlap"], "unverified");
                assert_eq!(v["effect"], "none");
            }
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "preview-compare-late-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(both(true).await, json!({"status":"REVISION_CHANGED"}));
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("comparison list missing")
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 2);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "preview-compare-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            let ordered = json!([
                ["baseline", 1],
                ["candidate", 1],
                ["baseline", 3],
                ["candidate", 3]
            ]);
            assert_eq!(
                counts["comparisonPreviews"],
                json!(ordered
                    .as_array()
                    .unwrap()
                    .iter()
                    .cloned()
                    .cycle()
                    .take(12)
                    .collect::<Vec<_>>())
            );
            for key in ["writes", "manualWrites", "creationWrites"] {
                assert_eq!(counts[key], 0);
            }
            return;
        }
        if historical_batch {
            use crate::native::{AthRead, PreviewRevision};
            let query = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::SavedDefinition("query-1"),
                    bounds(),
                )
                .await;
            let watcher = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(query["status"], "OK", "{query}");
            assert_eq!(watcher["status"], "OK", "{watcher}");
            let q = query["data"]["definition_revision"].as_str().unwrap();
            let w = watcher["data"]["definition_revision"].as_str().unwrap();
            let windows = [(1000, 2000), (3000, 4000)];
            let run = |watcher, windows| {
                workers.native_ath_historical_preview(
                    &scope,
                    &id,
                    &page,
                    PreviewRevision {
                        id: if watcher { "watcher-1" } else { "query-1" },
                        query: q,
                        definition: watcher.then_some(w),
                        profile: None,
                    },
                    windows,
                    bounds(),
                )
            };
            assert_eq!(
                run(false, &[(1000, 2000), (2000, 3000)]).await,
                json!({"status":"INVALID_INPUT"})
            );
            assert_eq!(
                run(false, &[(1000, 2000)]).await,
                json!({"status":"INVALID_INPUT"})
            );
            writeln!(fixture.0.stdin.as_mut().unwrap(), "preview-batch-normal").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            for watcher in [false, true] {
                let receipt = run(watcher, &windows).await;
                assert_eq!(receipt["status"], "OK", "{receipt}");
                let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                    workers
                        .artifact(
                            member,
                            &scope.work,
                            &id,
                            ArtifactOp::Read {
                                id: receipt["data"]["id"].as_str().unwrap().to_owned(),
                                options: reach_artifact::ReadOptions::default(),
                            },
                        )
                        .await
                else {
                    panic!("missing preview artifact")
                };
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                use sha2::{Digest, Sha256};
                assert_eq!(
                    receipt["data"]["sha256"],
                    format!("{:x}", Sha256::digest(&bytes))
                );
                assert_eq!(body["window_count"], 2);
                assert_eq!(body["match_observed_window_count"], 1);
                assert_eq!(
                    body["threshold_met_window_count"],
                    if watcher { json!(1) } else { Value::Null }
                );
                assert_eq!(body["windows"][0]["reported_total"], 3);
                assert_eq!(body["windows"][1]["reported_total"], 0);
                assert_eq!(body["effect"], "none");
                assert_eq!(body["snapshot"], "non_atomic");
            }
            let study = |proposed| {
                workers.native_ath_historical_threshold_study(
                    &scope,
                    &id,
                    &page,
                    PreviewRevision {
                        id: "watcher-1",
                        query: q,
                        definition: Some(w),
                        profile: None,
                    },
                    &windows,
                    proposed,
                    bounds(),
                )
            };
            assert_eq!(study(&[0, 2]).await, json!({"status":"INVALID_INPUT"}));
            assert_eq!(study(&[2, 2]).await, json!({"status":"INVALID_INPUT"}));
            let result = study(&[1, 2, 4]).await;
            assert_eq!(result["status"], "OK", "{result}");
            let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data { bytes, .. })) =
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: result["data"]["id"].as_str().unwrap().to_owned(),
                            options: reach_artifact::ReadOptions::default(),
                        },
                    )
                    .await
            else {
                panic!("missing threshold study artifact");
            };
            use sha2::{Digest, Sha256};
            assert_eq!(
                result["data"]["sha256"],
                format!("{:x}", Sha256::digest(&bytes))
            );
            let what_if: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(what_if["observed_minimum_hits"], 2);
            assert_eq!(what_if["scenarios"].as_array().unwrap().len(), 3);
            assert_eq!(
                what_if["scenarios"][0]["windows"][0]["comparison"],
                "would_meet_both"
            );
            assert_eq!(
                what_if["scenarios"][1]["windows"][1]["comparison"],
                "would_meet_neither"
            );
            assert_eq!(what_if["scenarios"][2]["fewer_meeting_windows"], 1);
            assert_eq!(what_if["scenarios"][2]["windows"][0]["reported_total"], 3);
            assert_eq!(what_if["mode"], "hypothetical_only");
            assert_eq!(what_if["alert_emission"], "unverified");
            assert_eq!(what_if["effect"], "none");
            writeln!(
                fixture.0.stdin.as_mut().unwrap(),
                "preview-batch-late-drift"
            )
            .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                study(&[1, 2, 4]).await,
                json!({"status":"REVISION_CHANGED"})
            );
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("missing list")
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 3);
            writeln!(fixture.0.stdin.as_mut().unwrap(), "preview-count").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({
                    "previewRequests":8,"validPreviews":8,"manualWrites":0,"writes":0,"creationWrites":0
                })
            );
            return;
        }
        if lifecycle {
            use crate::native::AthRead;
            // Exercise real Chromium, the bound Worker and the independently
            // validating Core. The fake DP changes only its returned scope.
            let read = |op| workers.read_native_ath(&scope, &id, &page, op, bounds());
            for (fault, operations) in [
                (
                    "normal",
                    vec![
                        AthRead::SavedQueries,
                        AthRead::SavedQuery("query-1"),
                        AthRead::SavedDefinition("query-1"),
                        AthRead::Watchers,
                        AthRead::Watcher("watcher-1"),
                        AthRead::WatcherDefinition("watcher-1"),
                        AthRead::RunHistory {
                            id: "watcher-1",
                            manual: true,
                        },
                    ],
                ),
                (
                    "foreign-query",
                    vec![
                        AthRead::SavedQueries,
                        AthRead::SavedQuery("query-1"),
                        AthRead::SavedDefinition("query-1"),
                    ],
                ),
                (
                    "foreign-query-org",
                    vec![
                        AthRead::SavedQueries,
                        AthRead::SavedQuery("query-1"),
                        AthRead::SavedDefinition("query-1"),
                    ],
                ),
                (
                    "foreign-watcher",
                    vec![
                        AthRead::Watchers,
                        AthRead::Watcher("watcher-1"),
                        AthRead::WatcherDefinition("watcher-1"),
                    ],
                ),
                (
                    "foreign-watcher-org",
                    vec![
                        AthRead::Watchers,
                        AthRead::Watcher("watcher-1"),
                        AthRead::WatcherDefinition("watcher-1"),
                    ],
                ),
                (
                    "foreign-history",
                    vec![
                        AthRead::RunHistory {
                            id: "watcher-1",
                            manual: true,
                        },
                        AthRead::RunHistory {
                            id: "watcher-1",
                            manual: false,
                        },
                    ],
                ),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "fixed-leaf-fault {fault}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"fault":fault})
                );
                for op in operations {
                    let result = read(op).await;
                    if fault == "normal" {
                        assert_eq!(result["status"], "OK", "{result}");
                    } else {
                        assert_eq!(result, json!({"status":"FORBIDDEN"}), "{fault}: {result}");
                    }
                }
            }
            writeln!(fixture.0.stdin.as_mut().unwrap(), "fixed-leaf-fault normal").unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"fault":"normal"})
            );
            eprintln!("FIXED_ATH_LEAF_WITNESS seven positive operations; fourteen foreign tenant/organization/history responses denied with no data");
            let initial = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            let query = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::SavedDefinition("query-1"),
                    bounds(),
                )
                .await;
            assert_eq!(initial["status"], "OK", "{initial}");
            assert_eq!(query["status"], "OK", "{query}");
            let old = initial["data"]["definition_revision"].as_str().unwrap();
            let qr = query["data"]["definition_revision"].as_str().unwrap();
            let run = |rev, active| {
                workers.read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::Lifecycle {
                        id: "watcher-1",
                        definition_revision: rev,
                        query_revision: qr,
                        expected_active: active,
                    },
                    bounds(),
                )
            };
            let result = run(old, false).await;
            assert_eq!(result["status"], "OK", "{result}");
            assert_eq!(result["data"]["manual"]["state"], "observed");
            assert_eq!(result["data"]["scheduled"]["state"], "observed");
            assert_eq!(result["data"]["attribution"], "unverified");
            assert_eq!(run(old, true).await["status"], "REVISION_CHANGED");
            let mut command = |cmd: &[u8]| {
                fixture.0.stdin.as_mut().unwrap().write_all(cmd).unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            };
            // The synthetic upstream changes its own state; no Native effect.
            command(b"lifecycle-active\n");
            assert_eq!(run(old, false).await["status"], "REVISION_CHANGED");
            let active = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(active["status"], "OK", "{active}");
            assert_eq!(active["data"]["active"], true);
            let new = active["data"]["definition_revision"].as_str().unwrap();
            let evidence = run(new, true).await;
            assert_eq!(evidence["status"], "OK", "{evidence}");
            assert_eq!(evidence["data"]["manual"]["state"], "not_observed");
            assert_eq!(evidence["data"]["scheduled"]["run"]["kind"], "scheduled");
            command(b"lifecycle-drift\n");
            assert_eq!(run(new, true).await["status"], "REVISION_CHANGED");
            command(b"lifecycle-denied\n");
            assert_eq!(run(new, true).await["status"], "FORBIDDEN");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["writes"], 0);
            assert_eq!(counts["creationWrites"], 0);
            assert_eq!(counts["manualWrites"], 0);
            return;
        }
        if soc {
            use crate::native::SocRead;
            let list = workers
                .read_native_soc(&scope, &id, &page, SocRead::Cases, bounds())
                .await;
            assert_eq!(list["status"], "OK", "{list}");
            assert_eq!(list["data"]["observed_count"], 1);
            assert!(list["data"].get("reported_total").is_none());
            if mode == Fault::SocWedged {
                // Its page process stands still: the read is answered in time, and a browser that does not end it either is
                // given up instead of being busy for ever.
                let profile = {
                    let live = workers.live.lock().await;
                    let entry = live.values().next().expect("the signed-in browser");
                    entry.worker.verified_profile().unwrap()
                };
                // A sandboxed page process has no directory of its own: it is known by the session of its browser.
                let rows = reach_supervisor::browser_process_table(&profile).unwrap();
                let sessions: Vec<i64> = rows
                    .iter()
                    .filter(|row| row.owned)
                    .map(|row| row.session)
                    .collect();
                let pages: Vec<u32> = rows
                    .iter()
                    .filter(|row| sessions.contains(&row.session))
                    .map(|row| row.pid)
                    .filter(|pid| {
                        fs::read_to_string(format!("/proc/{pid}/cmdline"))
                            .is_ok_and(|line| line.contains("--type=renderer"))
                    })
                    .collect();
                assert!(!pages.is_empty());
                for pid in &pages {
                    assert!(Command::new("kill")
                        .args(["-STOP", &pid.to_string()])
                        .status()
                        .unwrap()
                        .success());
                }
                let read = || {
                    workers.read_native_soc(
                        &scope,
                        &id,
                        &page,
                        SocRead::Cases,
                        crate::pages::Bounds {
                            deadline: Instant::now() + Duration::from_millis(1300),
                            cancellation: tokio_util::sync::CancellationToken::new(),
                        },
                    )
                };
                assert_eq!(read().await["status"], "DEADLINE_REACHED");
                let began = Instant::now();
                loop {
                    let next = read().await;
                    let status = next["status"].as_str().unwrap().to_owned();
                    if !["BROWSER_BUSY", "DEADLINE_REACHED"].contains(&status.as_str()) {
                        assert_ne!(status, "OK");
                        break;
                    }
                    assert!(
                        began.elapsed() < Duration::from_secs(30),
                        "the browser that does not answer is still held: {status}"
                    );
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                return;
            }
            // A read that runs out of time ends alone: nothing was changed, so the signed-in browser and its page stay.
            let cut = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Collection {
                        start: 1000,
                        end: 2000,
                        min_score: Some(70.0),
                    },
                    crate::pages::Bounds {
                        deadline: Instant::now() + Duration::from_millis(1150),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                )
                .await;
            assert_eq!(cut["status"], "DEADLINE_REACHED", "{cut}");
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                let next = workers
                    .read_native_soc(&scope, &id, &page, SocRead::Cases, bounds())
                    .await;
                if next["status"] == "OK" {
                    break;
                }
                assert_eq!(next["status"], "BROWSER_BUSY", "{next}");
                assert!(Instant::now() < until, "the page is still busy");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let analysis = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Investigation {
                        case_id: "case-1",
                        alert: ("alert-1", "aella-ser-fixture"),
                        start: 1000,
                        end: 2000,
                        limit: 5,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(analysis["status"], "OK", "{analysis}");
            assert_eq!(analysis["data"]["relationship"], "observed");
            assert_eq!(analysis["data"]["snapshot"], "non_atomic");
            assert_eq!(analysis["data"]["timeline"]["items"][0]["event_count"], 1);
            assert_eq!(
                analysis["data"]["events"]["items"][0]["alert"]["id"],
                "alert-1"
            );
            let collection = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Collection {
                        start: 1000,
                        end: 2000,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(collection["status"], "OK", "{collection}");
            assert_eq!(collection["data"]["collected"], 51);
            assert_eq!(collection["data"]["pages"], 2);
            assert_eq!(collection["data"]["duplicates"], 1);
            assert_eq!(collection["data"]["unkeyed"], 1);
            assert_eq!(collection["data"]["coverage"], "unverified");
            assert_eq!(collection["data"]["timeline"]["items"][0]["event_count"], 1);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-full\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            let began = Instant::now();
            let full = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Collection {
                        start: 1000,
                        end: 2000,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(full["status"], "OK", "{full}");
            assert_eq!(full["data"]["collected"], 500);
            assert_eq!(full["data"]["pages"], 10);
            assert_eq!(full["data"]["coverage"], "partial");
            assert_eq!(full["data"]["reason"], "page_limit");
            assert_eq!(full["data"]["duplicates"], 0);
            let bytes = serde_json::to_vec(&full).unwrap().len();
            assert!(bytes > 256 * 1024);
            eprintln!(
                "SOC full 500-row collection: {} bytes, {}ms",
                bytes,
                began.elapsed().as_millis()
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-offsets\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap()["offsets"],
                json!((0..10).map(|i| i * 50).collect::<Vec<_>>())
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-foreign\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            let foreign = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Collection {
                        start: 1000,
                        end: 2000,
                        min_score: Some(70.0),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(foreign["status"], "FORBIDDEN", "{foreign}");
            assert!(foreign.get("data").is_none());
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-report\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            // A report is a separate bounded batch, not an ordinary 50s
            // page operation. Verify the same caller deadline guard first.
            let short = workers
                .native_soc_report_artifact(
                    &scope,
                    &id,
                    &page,
                    0,
                    14400000,
                    Some(70.0),
                    crate::pages::Bounds {
                        deadline: Instant::now() + Duration::from_millis(1000),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                )
                .await;
            assert_eq!(short["status"], "DEADLINE_REACHED");
            assert!(short.get("data").is_none());
            let began = Instant::now();
            let receipt = workers
                .native_soc_report_artifact(
                    &scope,
                    &id,
                    &page,
                    0,
                    14400000,
                    Some(70.0),
                    crate::pages::Bounds {
                        deadline: Instant::now() + Duration::from_secs(120),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                )
                .await;
            assert_eq!(receipt["status"], "OK", "{receipt}");
            let metadata = &receipt["data"];
            assert_eq!(metadata["source"], "native_api");
            assert_eq!(metadata["mime_type"], "application/json");
            assert_eq!(metadata["site_id"], id);
            assert_eq!(metadata["page_id"], page);
            let artifact_id = metadata["id"].as_str().unwrap().to_owned();
            assert_eq!(
                metadata["uri"],
                format!("isoc-artifact://download/{}/{id}/{artifact_id}", scope.work)
            );
            let total = metadata["bytes"].as_u64().unwrap() as usize;
            let mut bytes = Vec::new();
            while bytes.len() < total {
                let result = workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: artifact_id.clone(),
                            options: reach_artifact::ReadOptions {
                                offset: Some(bytes.len() as i64),
                                ..Default::default()
                            },
                        },
                    )
                    .await;
                let Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Data {
                    bytes: chunk,
                    range_start,
                    ..
                })) = result
                else {
                    panic!("generated artifact range missing");
                };
                assert_eq!(range_start, Some(bytes.len() as u64));
                assert!(!chunk.is_empty());
                bytes.extend_from_slice(&chunk);
            }
            assert_eq!(bytes.len(), total);
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                metadata["sha256"].as_str().unwrap()
            );
            let evidence: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(evidence["format"], "reach-native-soc-report-v1");
            assert_eq!(evidence["site_id"], id);
            assert_eq!(evidence["page_id"], page);
            let report = &evidence["result"];
            assert_eq!(report["status"], "OK");
            assert_eq!(report["data"]["summary"]["rows_retained"], 2000);
            assert_eq!(report["data"]["summary"]["pages"], 40);
            assert_eq!(report["data"]["summary"]["limited_windows"], 4);
            assert_eq!(
                report["data"]["summary"]["observed_histogram_sum"],
                "36028797018963964"
            );
            assert_eq!(report["data"]["coverage"], "partial");
            let size = bytes.len();
            assert!(size > 1024 * 1024);
            eprintln!(
                "SOC full four-window report: {} bytes, {}ms",
                size,
                began.elapsed().as_millis()
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-offsets\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap()["offsets"],
                json!((0..4)
                    .flat_map(|w| (0..10).map(move |i| [w * 3600000, i * 50]))
                    .collect::<Vec<_>>())
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"soc-report-foreign\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ready"], true);
            let foreign_report = workers
                .native_soc_report_artifact(&scope, &id, &page, 0, 7200000, Some(70.0), bounds())
                .await;
            assert_eq!(foreign_report["status"], "FORBIDDEN");
            assert!(foreign_report.get("data").is_none());
            let Some(ArtifactAnswer::Reply(list)) = workers
                .artifact(member, &scope.work, &id, ArtifactOp::List)
                .await
            else {
                panic!("artifact list missing");
            };
            assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
            // Another member's Work holds no such artifact: the answer is the
            // ordinary NOT_OBSERVED status and carries no data.
            assert!(matches!(
                workers
                    .artifact(
                        "fixture-unrelated-member",
                        &fixture_scope(workers, "fixture-unrelated-member").work,
                        &id,
                        ArtifactOp::Read {
                            id: artifact_id.clone(),
                            options: Default::default()
                        }
                    )
                    .await,
                Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Status(
                    "NOT_OBSERVED"
                )))
            ));

            let wrong = workers
                .read_native_soc(
                    &scope,
                    &id,
                    &page,
                    SocRead::Case {
                        id: "case-1",
                        alert: Some(("other-alert", "aella-ser-fixture")),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(wrong["status"], "NOT_OBSERVED", "{wrong}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let counts: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(counts["writes"], 0);
            assert_eq!(counts["creationWrites"], 0);
            assert_eq!(counts["manualWrites"], 0);
            assert!(workers.close_work_site(member, &scope.work, &id).await);
            // The temporary artifact goes with its site: reading it now is the
            // ordinary NOT_OBSERVED status and carries no data.
            assert!(matches!(
                workers
                    .artifact(
                        member,
                        &scope.work,
                        &id,
                        ArtifactOp::Read {
                            id: artifact_id,
                            options: Default::default()
                        }
                    )
                    .await,
                Some(ArtifactAnswer::Read(reach_artifact::ReadOutcome::Status(
                    "NOT_OBSERVED"
                )))
            ));

            return;
        }
        if rename {
            use crate::native::AthRead;
            let before = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::SavedDefinition("query-1"),
                    bounds(),
                )
                .await;
            let watcher = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(before["status"], "OK", "{before}");
            assert_eq!(watcher["status"], "OK", "{watcher}");
            let rev = before["data"]["definition_revision"].as_str().unwrap();
            let params = json!({"id":"query-1","expected":"Fixture query","name":"Renamed fixture query","definition_revision":rev});
            let mut stale = params.clone();
            stale["definition_revision"] = json!("0".repeat(64));
            assert_eq!(
                workers
                    .execute_native_query_rename(
                        &scope,
                        &id,
                        &page,
                        Uuid::new_v4(),
                        stale,
                        bounds()
                    )
                    .await["status"],
                "REVISION_CHANGED"
            );
            let result = workers
                .execute_native_query_rename(&scope, &id, &page, request, params.clone(), bounds())
                .await;
            assert_eq!(
                result["status"],
                if mode == Fault::QueryRename(0) {
                    "VERIFIED"
                } else {
                    "PENDING"
                },
                "{result}"
            );
            let repeat = workers
                .execute_native_query_rename(&scope, &id, &page, request, params.clone(), bounds())
                .await;
            assert_eq!(
                repeat["status"],
                if mode == Fault::QueryRename(0) {
                    "REQUEST_ID_IN_USE"
                } else {
                    "PENDING"
                },
                "{repeat}"
            );
            if mode == Fault::QueryRename(1) {
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"rename-healthy\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                let recovered = workers
                    .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                    .await;
                assert_eq!(recovered["status"], "VERIFIED", "{recovered}");
            }
            if mode == Fault::QueryRename(2) {
                assert_eq!(
                    workers
                        .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                        .await["status"],
                    "PENDING"
                );
                assert_eq!(
                    workers.native_schedule_receipt(&scope, &id, request).await,
                    None
                );
            } else {
                let after = workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::SavedDefinition("query-1"),
                        bounds(),
                    )
                    .await;
                assert_eq!(after["data"]["name"], "Renamed fixture query");
                assert_eq!(before["data"]["conditions"], after["data"]["conditions"]);
                assert_ne!(
                    before["data"]["definition_revision"],
                    after["data"]["definition_revision"]
                );
                assert_eq!(
                    workers.native_schedule_receipt(&scope, &id, request).await,
                    Some(reach_state::native_intent::TerminalReceipt::Verified)
                );
            }
            assert_eq!(
                workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::WatcherDefinition("watcher-1"),
                        bounds()
                    )
                    .await,
                watcher
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"rename-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"renameWrites":1,"validRenames":1,"writes":0,"creationWrites":0,"manualWrites":0})
            );
            return;
        }
        if manual {
            use crate::native::AthRead;
            let before = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(before["status"], "OK", "{before}");
            let rev = before["data"]["definition_revision"].as_str().unwrap();
            let bad = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::PlanManualRun {
                        id: "watcher-1",
                        expected_name: "Fixture ATH",
                        definition_revision: &"0".repeat(64),
                    },
                    bounds(),
                )
                .await;
            assert_eq!(bad["status"], "REVISION_CHANGED", "{bad}");
            let plan = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::PlanManualRun {
                        id: "watcher-1",
                        expected_name: "Fixture ATH",
                        definition_revision: rev,
                    },
                    bounds(),
                )
                .await;
            assert_eq!(plan["status"], "NATIVE_PLAN", "{plan}");
            assert_eq!(plan["data"]["definition_revision"], rev);
            assert_eq!(plan["data"]["previous_start"], 1000);
            assert_eq!(plan["data"]["body"]["query_id"], "query-1");
            assert_eq!(plan["data"]["body"]["active"], false);
            assert_eq!(
                serde_json::from_str::<Value>(plan["data"]["body_json"].as_str().unwrap()).unwrap(),
                plan["data"]["body"]
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"manual-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"manualWrites":0,"validManualWrites":0,"writes":0,"creationWrites":0})
            );
            if manual_dispatch {
                let params = json!({"id":"watcher-1","expected_name":"Fixture ATH","definition_revision":rev});
                let expected = if manual_lost {
                    json!({"status":"PENDING"})
                } else {
                    json!({"status":"ACKNOWLEDGED_UNVERIFIED","data":{"response_code":200}})
                };
                let result = workers
                    .execute_native_manual(&scope, &id, &page, request, params.clone(), bounds())
                    .await;
                assert_eq!(result, expected, "{result}");
                let history = workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::RunHistory {
                            id: "watcher-1",
                            manual: true,
                        },
                        bounds(),
                    )
                    .await;
                assert_eq!(history["status"], "OK", "{history}");
                assert_eq!(history["data"]["start_ts"], 3000);
                assert_eq!(
                    workers
                        .execute_native_manual(
                            &scope,
                            &id,
                            &page,
                            request,
                            params.clone(),
                            bounds()
                        )
                        .await,
                    expected
                );
                assert_eq!(
                    workers
                        .execute_native_manual(&scope, &id, &page, Uuid::new_v4(), params, bounds())
                        .await["status"],
                    "TARGET_BUSY"
                );
                assert_eq!(
                    workers
                        .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                        .await,
                    expected
                );
                assert_eq!(
                    workers.native_schedule_receipt(&scope, &id, request).await,
                    None
                );
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"manual-count\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"manualWrites":1,"validManualWrites":1,"writes":0,"creationWrites":0})
                );
            }
            return;
        }
        if workflow {
            use crate::native::AthRead;
            let q = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::SavedDefinition("query-1"),
                    bounds(),
                )
                .await;
            let w = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(q["status"], "OK", "{q}");
            assert_eq!(w["status"], "OK", "{w}");
            let mut parameters = json!({"id":"watcher-1","name":"Fixture ATH","query_id":"query-1",
                "definition_revision":w["data"]["definition_revision"],"query_revision":q["data"]["definition_revision"],
                "interval_minutes":5,"minimum_hits":2,"new_query":{"name":"New fixture query","event_type":"dns"},
                "start":1000,"end":2000});
            if compound_workflow {
                let profiles: Value = serde_json::from_str(include_str!(
                    "../../tests/support/query_creation_profiles.json"
                ))
                .unwrap();
                parameters["new_query"] = json!({"name":"New fixture compound query","expression":{"all":[{"any":[{"field":"event_type","operator":"eq","values":["dns"]},{"field":"event_type","operator":"eq","values":["http"]}]},{"field":"score","operator":"gte","values":[70]}]},"profile_revision":profiles[0]["revision"]});
            }
            let first = workers
                .execute_native_condition_workflow(
                    &scope,
                    &id,
                    &page,
                    request,
                    parameters.clone(),
                    bounds(),
                )
                .await;
            assert_ne!(first["status"], "VERIFIED", "{first}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"previewRequests":1,"validPreviews":0,"manualWrites":0,"writes":0,"creationWrites":1}),
                "{first}"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"workflow-preview-ready\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let mut changed = parameters.clone();
            changed["new_query"]["event_type"] = json!("http");
            assert_eq!(
                workers
                    .execute_native_condition_workflow(
                        &scope,
                        &id,
                        &page,
                        request,
                        changed,
                        bounds()
                    )
                    .await["status"],
                "CONFLICT"
            );
            // Recreate the actual browser allocation, not merely a second
            // invocation on the original Worker. The checkpoint must survive.
            assert!(workers.close_all().await);
            assert!(matches!(
                workers.open_for_connection(member, &scope.work, &id).await,
                SiteActivation::Ready
            ));
            let page = workers
                .pages(member, &scope.work, &id)
                .await
                .unwrap()
                .remove(0);
            let resumed = workers
                .execute_native_condition_workflow(
                    &scope,
                    &id,
                    &page,
                    request,
                    Value::Null,
                    bounds(),
                )
                .await;
            assert_eq!(resumed["status"], "VERIFIED", "{resumed}");
            assert_eq!(resumed["data"]["query_id"], "query-created");
            assert_eq!(resumed["data"]["preview"]["reported_total"], 3);
            assert_eq!(
                workers
                    .execute_native_condition_workflow(
                        &scope,
                        &id,
                        &page,
                        request,
                        parameters,
                        bounds()
                    )
                    .await,
                resumed
            );
            assert_eq!(
                workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        AthRead::SavedDefinition("query-1"),
                        bounds()
                    )
                    .await,
                q
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"previewRequests":2,"validPreviews":1,"manualWrites":0,"writes":1,"creationWrites":1})
            );
            return;
        }
        if edit {
            let before = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(before["status"], "OK", "{before}");
            let mut parameters = fixture_params();
            parameters["name"] = json!("Edited fixture ATH");
            parameters["minimum_hits"] = json!(7);
            parameters["interval_minutes"] = json!(5);
            parameters["expected_definition"] = json!({"name":"Fixture ATH","minimum_hits":2,"revision":before["data"]["definition_revision"]});
            if replace {
                parameters["name"] = before["data"]["name"].clone();
                parameters["minimum_hits"] = before["data"]["minimum_hits"].clone();
                parameters["query_id"] = json!("query-compound");
                parameters["expected_definition"]["query_id"] = before["data"]["query_id"].clone();
                let destination = workers
                    .read_native_ath(
                        &scope,
                        &id,
                        &page,
                        crate::native::AthRead::SavedDefinition("query-compound"),
                        bounds(),
                    )
                    .await;
                assert_eq!(destination["status"], "OK", "{destination}");
                parameters["expected_definition"]["destination_query_revision"] =
                    destination["data"]["definition_revision"].clone();
                let mut stale_destination = parameters.clone();
                stale_destination["expected_definition"]["destination_query_revision"] =
                    json!("0".repeat(64));
                assert_eq!(
                    workers
                        .execute_native_schedule(
                            &scope,
                            &id,
                            &page,
                            Uuid::new_v4(),
                            stale_destination,
                            bounds()
                        )
                        .await["status"],
                    "REVISION_CHANGED"
                );
                let mut wrong = parameters.clone();
                wrong["expected_definition"]["query_id"] = json!("wrong-query");
                assert_eq!(
                    workers
                        .execute_native_schedule(
                            &scope,
                            &id,
                            &page,
                            Uuid::new_v4(),
                            wrong,
                            bounds()
                        )
                        .await["status"],
                    "CONFLICT"
                );
            }
            let mut stale = parameters.clone();
            stale["expected_definition"]["revision"] = json!("0".repeat(64));
            assert_eq!(
                workers
                    .execute_native_schedule(&scope, &id, &page, Uuid::new_v4(), stale, bounds())
                    .await["status"],
                "REVISION_CHANGED"
            );
            let answer = workers
                .execute_native_schedule(&scope, &id, &page, request, parameters.clone(), bounds())
                .await;
            assert_eq!(answer["status"], "VERIFIED", "{answer}");
            let after = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(after["status"], "OK", "{after}");
            assert_eq!(after["data"]["name"], parameters["name"]);
            assert_eq!(after["data"]["minimum_hits"], parameters["minimum_hits"]);
            assert_eq!(after["data"]["query_id"], parameters["query_id"]);
            assert_eq!(after["data"]["interval_minutes"], 5);
            assert_eq!(after["data"]["active"], false);
            assert_ne!(
                before["data"]["definition_revision"],
                after["data"]["definition_revision"]
            );
            assert_eq!(
                workers
                    .execute_native_schedule(
                        &scope,
                        &id,
                        &page,
                        request,
                        parameters.clone(),
                        bounds()
                    )
                    .await["status"],
                "REQUEST_ID_IN_USE"
            );
            assert_eq!(
                workers
                    .execute_native_schedule(
                        &scope,
                        &id,
                        &page,
                        Uuid::new_v4(),
                        parameters,
                        bounds()
                    )
                    .await["status"],
                "CONFLICT"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":1,"validWrites":1,"minutes":5})
            );
            return;
        }
        if clone {
            let before = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(before["status"], "OK", "{before}");
            let (_, mut parameters, _) = fixture_creation(true);
            parameters["clone_source"] = json!({"id":"watcher-1","name":"Fixture ATH","revision":before["data"]["definition_revision"]});
            let mut stale = parameters.clone();
            stale["clone_source"]["revision"] = json!("0".repeat(64));
            let mut changed = parameters.clone();
            changed["minimum_hits"] = json!(3);
            for (bad, expected) in [(stale, "REVISION_CHANGED"), (changed, "CONFLICT")] {
                let answer = workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        Uuid::new_v4(),
                        ("ath.definition.create", bad),
                        bounds(),
                    )
                    .await;
                assert_eq!(answer["status"], expected, "{answer}");
            }
            let answer = workers
                .execute_native_creation(
                    &scope,
                    &id,
                    &page,
                    request,
                    ("ath.definition.create", parameters.clone()),
                    bounds(),
                )
                .await;
            // Saving an ATH reports the definition re-read from the provider.
            let created = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-created"),
                    bounds(),
                )
                .await;
            assert_eq!(created["status"], "OK", "{created}");
            assert_eq!(
                answer,
                json!({"status":"VERIFIED","data":{"id":"watcher-created","definition":created["data"],
                    "state":"saved_and_reread","execution":"unverified","publication":"unverified"}})
            );
            let source = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(source, before);
            let target = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-created"),
                    bounds(),
                )
                .await;
            assert_eq!(target["status"], "OK", "{target}");
            assert_eq!(target["data"]["name"], parameters["name"]);
            for field in ["query_id", "interval_minutes", "minimum_hits", "active"] {
                assert_eq!(target["data"][field], before["data"][field]);
            }
            for (retry, expected) in [(request, "REQUEST_ID_IN_USE"), (Uuid::new_v4(), "CONFLICT")]
            {
                let answer = workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        retry,
                        ("ath.definition.create", parameters.clone()),
                        bounds(),
                    )
                    .await;
                assert_eq!(answer["status"], expected, "{answer}");
            }
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"creation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"creationWrites":1,"validCreations":1})
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":0,"validWrites":0,"minutes":5})
            );
            return;
        }
        if compound {
            let expression = json!({"all":[{"any":[{"field":"event_type","operator":"eq","values":["dns"]},{"field":"event_type","operator":"eq","values":["http"]}]},{"field":"score","operator":"gte","values":[70]}]});
            let profiles: Value = serde_json::from_str(include_str!(
                "../../tests/support/query_creation_profiles.json"
            ))
            .unwrap();
            use crate::native::AthRead;
            let read = |op| workers.read_native_ath(&scope, &id, &page, op, bounds());
            let q = read(AthRead::SavedDefinition("query-compound")).await;
            let w = read(AthRead::WatcherDefinition("watcher-compound")).await;
            assert_eq!(q["status"], "OK", "{q}");
            assert_eq!(w["status"], "OK", "{w}");
            let qrev = q["data"]["definition_revision"].as_str().unwrap();
            let wrev = w["data"]["definition_revision"].as_str().unwrap();
            let profile = profiles[0]["revision"].as_str().unwrap();
            let wrong = "0".repeat(64);
            let preview = |id, definition_revision, profile_revision| AthRead::PinnedPreview {
                id,
                start: 1000,
                end: 2000,
                query_revision: qrev,
                definition_revision,
                profile_revision,
            };
            assert_eq!(
                read(preview("query-compound", None, None)).await["status"],
                "DEFINITION_UNSUPPORTED"
            );
            assert_eq!(
                read(preview("query-compound", None, Some(&wrong))).await["status"],
                "NOT_OBSERVED"
            );
            let tested = read(preview("query-compound", None, Some(profile))).await;
            assert_eq!(
                tested,
                json!({"status":"OK","data":{"id":"query-compound","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","query_revision":qrev,"profile_revision":profile}})
            );
            let tested = read(preview("watcher-compound", Some(wrev), Some(profile))).await;
            assert_eq!(
                tested,
                json!({"status":"OK","data":{"id":"watcher-compound","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","query_revision":qrev,"definition_revision":wrev,"query_id":"query-compound","minimum_hits":2,"threshold_met":true,"profile_revision":profile}})
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-wrong-hit\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                read(preview("query-compound", None, Some(profile))).await["status"],
                "UPSTREAM_ERROR"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"previewRequests":3,"validPreviews":3,"manualWrites":0,"writes":0,"creationWrites":0})
            );
            let parameters = json!({"name":"New fixture compound query","expression":expression,"profile_revision":profiles[0]["revision"]});
            for bad in [
                json!({"name":"New fixture compound query","expression":expression,"profile_revision":"0".repeat(64)}),
                json!({"name":"New fixture compound query","expression":{"field":"score","operator":"gte","values":["70"]},"profile_revision":profiles[0]["revision"]}),
            ] {
                assert_eq!(
                    workers
                        .execute_native_creation(
                            &scope,
                            &id,
                            &page,
                            Uuid::new_v4(),
                            ("query.saved.create", bad),
                            bounds()
                        )
                        .await["status"],
                    "INVALID_INPUT"
                );
            }
            let answer = workers
                .execute_native_creation(
                    &scope,
                    &id,
                    &page,
                    request,
                    ("query.saved.create", parameters.clone()),
                    bounds(),
                )
                .await;
            assert_eq!(
                answer,
                json!({"status":"VERIFIED","data":{"id":"query-created"}})
            );
            assert_eq!(
                workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        request,
                        ("query.saved.create", parameters),
                        bounds()
                    )
                    .await["status"],
                "REQUEST_ID_IN_USE"
            );
            assert_eq!(
                workers.native_schedule_receipt(&scope, &id, request).await,
                Some(reach_state::native_intent::TerminalReceipt::Verified)
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"creation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"creationWrites":1,"validCreations":1})
            );
            return;
        }
        if let Some(peer) = &peer {
            let ath = creation.expect("race requires create");
            let (operation, parameters, _) = fixture_creation(ath);
            let other_member = "fixture-peer-member";
            let other_scope = fixture_scope(workers, other_member);
            let other_site = peer.site_id.to_string();
            assert!(matches!(
                workers
                    .open_for_connection(other_member, &other_scope.work, &other_site)
                    .await,
                SiteActivation::Ready
            ));
            let other_page = workers
                .pages(other_member, &other_scope.work, &other_site)
                .await
                .unwrap()
                .remove(0);
            let (_, _, lease_a, _) = workers.native_route(&scope, &id).await.unwrap();
            let (_, _, lease_b, _) = workers
                .native_route(&other_scope, &other_site)
                .await
                .unwrap();
            assert_ne!(lease_a.member, lease_b.member);
            assert_ne!(lease_a.site, lease_b.site);
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(if ath {
                    b"arm-race-ath\n"
                } else {
                    b"arm-race-query\n"
                })
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"armed":true})
            );
            let other_request = Uuid::new_v4();
            let (a, b) = tokio::join!(
                workers.execute_native_creation(
                    &scope,
                    &id,
                    &page,
                    request,
                    (operation, parameters.clone()),
                    bounds()
                ),
                workers.execute_native_creation(
                    &other_scope,
                    &other_site,
                    &other_page,
                    other_request,
                    (operation, parameters.clone()),
                    bounds()
                )
            );
            let (
                winner_member,
                winner_site,
                winner_page,
                winner_request,
                loser_member,
                loser_site,
                loser_page,
                loser_request,
            ) = match (a["status"].as_str(), b["status"].as_str()) {
                (Some("PENDING"), Some("TARGET_BUSY")) => (
                    member,
                    id.as_str(),
                    page.as_str(),
                    request,
                    other_member,
                    other_site.as_str(),
                    other_page.as_str(),
                    other_request,
                ),
                (Some("TARGET_BUSY"), Some("PENDING")) => (
                    other_member,
                    other_site.as_str(),
                    other_page.as_str(),
                    other_request,
                    member,
                    id.as_str(),
                    page.as_str(),
                    request,
                ),
                _ => panic!("expected one durable admission: {a}, {b}"),
            };
            let pending = workers
                .discover_native_pending(&fixture_scope(workers, winner_member), winner_site)
                .await
                .unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].request, winner_request);
            assert!(pending[0].dispatched && !pending[0].quiesced);
            assert!(workers
                .discover_native_pending(&fixture_scope(workers, loser_member), loser_site)
                .await
                .unwrap()
                .is_empty());
            let (_, _, winner_lease, _) = workers
                .native_route(&fixture_scope(workers, winner_member), winner_site)
                .await
                .unwrap();
            let (_, _, loser_lease, _) = workers
                .native_route(&fixture_scope(workers, loser_member), loser_site)
                .await
                .unwrap();
            let recovered = workers
                .settings
                .leases
                .scoped_native_ledger(
                    &winner_lease,
                    &workers.settings.works,
                    &fixture_scope(workers, &winner_lease.member),
                )
                .unwrap()
                .recover_native(&key, winner_request)
                .unwrap()
                .unwrap();
            assert!(recovered.assigned_id.is_none());
            assert!(workers
                .settings
                .leases
                .scoped_native_ledger(
                    &loser_lease,
                    &workers.settings.works,
                    &fixture_scope(workers, &loser_lease.member)
                )
                .unwrap()
                .recover_native(&key, winner_request)
                .is_err());
            assert_eq!(
                workers
                    .reconcile_native_schedule(
                        &fixture_scope(workers, loser_member),
                        loser_site,
                        loser_page,
                        winner_request,
                        bounds()
                    )
                    .await["status"],
                "OUTCOME_UNKNOWN"
            );
            assert_eq!(
                workers
                    .execute_native_creation(
                        &fixture_scope(workers, winner_member),
                        winner_site,
                        winner_page,
                        winner_request,
                        (operation, parameters.clone()),
                        bounds()
                    )
                    .await["status"],
                "PENDING"
            );
            assert_eq!(
                workers
                    .execute_native_creation(
                        &fixture_scope(workers, loser_member),
                        loser_site,
                        loser_page,
                        loser_request,
                        (operation, parameters),
                        bounds()
                    )
                    .await["status"],
                "CONFLICT"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"race-proof\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"accounts":["fixture","fixture-peer"],"creationWrites":1,"validCreations":1})
            );
            return;
        }
        if let Some(ath) = creation.filter(|_| !held) {
            let (operation, parameters, _) = fixture_creation(ath);
            let answer = workers
                .execute_native_creation(
                    &scope,
                    &id,
                    &page,
                    request,
                    (operation, parameters.clone()),
                    bounds(),
                )
                .await;
            assert_eq!(answer["status"], "PENDING", "{answer}");
            let pending = workers.discover_native_pending(&scope, &id).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].request, request);
            assert!(pending[0].dispatched);
            assert_eq!(pending[0].quiesced, creation_receipt);
            assert_eq!(
                workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        request,
                        (operation, parameters),
                        bounds()
                    )
                    .await["status"],
                "PENDING"
            );
            assert!(workers
                .native_schedule_receipt(&scope, &id, request)
                .await
                .is_none());
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"creation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"creationWrites":1,"validCreations":1})
            );
            return;
        }
        let params = fixture_params();
        let mut original_definition_revision = None;
        if mode == Fault::None {
            use crate::native::AthRead;
            let query = json!({"id":"query-1","name":"Fixture query"});
            let watcher = json!({"id":"watcher-1","name":"Fixture ATH","active":false});
            for (read, expected) in [
                (
                    AthRead::SavedQueries,
                    json!({"items":[query.clone()],"completeness":"unverified"}),
                ),
                (AthRead::SavedQuery("query-1"), query),
                (
                    AthRead::Watchers,
                    json!({"items":[watcher.clone()],"completeness":"unverified"}),
                ),
                (AthRead::Watcher("watcher-1"), watcher),
                (
                    AthRead::RunHistory {
                        id: "watcher-1",
                        manual: true,
                    },
                    json!({"id":"watcher-1","kind":"manual","start_ts":1000,"end_ts":2000,"stages":{"input":"success","action":"skipped"}}),
                ),
                (
                    AthRead::RunHistory {
                        id: "watcher-1",
                        manual: false,
                    },
                    json!({"id":"watcher-1","kind":"scheduled","start_ts":900,"end_ts":2000,"stages":{"input":"success","action":"skipped"}}),
                ),
            ] {
                let actual = workers
                    .read_native_ath(&scope, &id, &page, read, bounds())
                    .await;
                assert_eq!(actual, json!({"status":"OK","data":expected}));
            }
            let read = |op| workers.read_native_ath(&scope, &id, &page, op, bounds());
            let q = read(AthRead::SavedDefinition("query-1")).await;
            assert_eq!(q["status"], "OK", "{q}");
            let rev = q["data"]["definition_revision"].as_str().unwrap();
            let impact = || AthRead::QueryDependencies {
                id: "query-1",
                query_revision: rev,
            };
            let wrong = "0".repeat(64);
            assert_eq!(
                read(AthRead::QueryDependencies {
                    id: "query-1",
                    query_revision: &wrong
                })
                .await["status"],
                "REVISION_CHANGED"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"dependencies-on\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let observed = read(impact()).await;
            assert_eq!(observed["status"], "OK", "{observed}");
            assert_eq!(observed["data"]["inventory_count"], 3);
            assert_eq!(observed["data"]["references"][0]["id"], "watcher-1");
            assert_eq!(
                observed["data"]["other_observed"][0]["id"],
                "watcher-compound"
            );
            assert_eq!(
                observed["data"]["unresolved"][0]["id"],
                "watcher-unsupported"
            );
            assert_eq!(observed["data"]["completeness"], "unverified");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"dependencies-drift\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(read(impact()).await["status"], "REVISION_CHANGED");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"dependencies-off\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"rename-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"renameWrites":0,"validRenames":0,"writes":0,"creationWrites":0,"manualWrites":0})
            );
            let query_plan = read(AthRead::PlanSavedQuery {
                name: "New fixture query",
                event_type: "dns",
            })
            .await;
            assert_eq!(query_plan["status"], "NATIVE_PLAN", "{query_plan}");
            assert_eq!(query_plan["data"]["body"]["name"], "New fixture query");
            let ath_plan = read(AthRead::PlanInactiveWatcher {
                name: "New fixture ATH",
                query_id: "query-1",
                interval_minutes: 5,
                minimum_hits: 2,
            })
            .await;
            assert_eq!(ath_plan["status"], "NATIVE_PLAN", "{ath_plan}");
            assert_eq!(ath_plan["data"]["body"]["active"], false);
            assert_eq!(
                read(AthRead::PlanSavedQuery {
                    name: "Fixture query",
                    event_type: "dns"
                })
                .await["status"],
                "CONFLICT"
            );
            assert_eq!(
                read(AthRead::PlanInactiveWatcher {
                    name: "Fixture ATH",
                    query_id: "query-1",
                    interval_minutes: 5,
                    minimum_hits: 2
                })
                .await["status"],
                "CONFLICT"
            );
            let definition = read(AthRead::WatcherDefinition("watcher-1")).await;
            assert_eq!(definition["status"], "OK", "{definition}");
            assert_eq!(definition["data"]["interval_minutes"], 5);
            assert_eq!(definition["data"]["minimum_hits"], 2);
            assert_eq!(definition["data"]["query_id"], "query-1");
            assert_eq!(
                definition["data"]["definition_kind"],
                "single_query_threshold_actionless"
            );
            assert_eq!(
                definition["data"]["definition_revision"]
                    .as_str()
                    .unwrap()
                    .len(),
                64
            );
            original_definition_revision = definition["data"]["definition_revision"]
                .as_str()
                .map(str::to_owned);
            let query_definition = read(AthRead::SavedDefinition("query-1")).await;
            assert_eq!(query_definition["status"], "OK", "{query_definition}");
            let query_revision = query_definition["data"]["definition_revision"]
                .as_str()
                .unwrap();
            let definition_revision = original_definition_revision.as_deref().unwrap();
            let preview = |id, query_revision, definition_revision| AthRead::PinnedPreview {
                id,
                start: 1000,
                end: 2000,
                query_revision,
                definition_revision,
                profile_revision: None,
            };
            let wrong = "0".repeat(64);
            assert_eq!(
                read(preview("query-1", &wrong, None)).await["status"],
                "REVISION_CHANGED"
            );
            assert_eq!(
                read(preview("watcher-1", query_revision, Some(&wrong))).await["status"],
                "REVISION_CHANGED"
            );
            let tested = read(preview("query-1", query_revision, None)).await;
            assert_eq!(
                tested,
                json!({"status":"OK","data":{"id":"query-1","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","query_revision":query_revision}})
            );
            let tested = read(preview(
                "watcher-1",
                query_revision,
                Some(definition_revision),
            ))
            .await;
            assert_eq!(
                tested,
                json!({"status":"OK","data":{"id":"watcher-1","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","query_revision":query_revision,"definition_revision":definition_revision,"query_id":"query-1","minimum_hits":2,"threshold_met":true}})
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-drift\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                read(preview(
                    "watcher-1",
                    query_revision,
                    Some(definition_revision)
                ))
                .await["status"],
                "REVISION_CHANGED"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-reset\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"previewRequests":3,"validPreviews":3,"manualWrites":0,"writes":0,"creationWrites":0})
            );
            let compound = read(AthRead::SavedDefinition("query-compound")).await;
            assert_eq!(compound["status"], "OK", "{compound}");
            assert_eq!(compound["data"]["semantics"], "unverified");
            assert_eq!(
                compound["data"]["conditions"],
                json!({"modifier":"or","conditions":[
                  {"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]},{"field":"score","type":"number","op":">=","value":[70]}]},
                  {"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["http"]},{"field":"score","type":"number","op":">=","value":[80]}]}
                ]})
            );
            assert_eq!(
                compound,
                read(AthRead::SavedDefinition("query-compound")).await
            );
            assert_eq!(
                read(AthRead::SavedDefinition("query-unsupported")).await["status"],
                "DEFINITION_UNSUPPORTED"
            );
            assert_eq!(
                read(AthRead::WatcherDefinition("watcher-unsupported")).await["status"],
                "DEFINITION_UNSUPPORTED"
            );
            assert_eq!(
                workers
                    .read_native_ath(&scope, &id, &page, AthRead::Watcher("../bad"), bounds())
                    .await["status"],
                "INVALID_INPUT"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":0,"validWrites":0,"minutes":5})
            );
        }
        if mode == Fault::None {
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"creation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"creationWrites":0,"validCreations":0})
            );
            for (operation, parameters, assigned) in [
                (
                    "query.saved.create",
                    json!({"name":"New fixture query","event_type":"dns"}),
                    "query-created",
                ),
                (
                    "ath.definition.create",
                    json!({"name":"New fixture ATH","query_id":"query-1","interval_minutes":5,"minimum_hits":2}),
                    "watcher-created",
                ),
            ] {
                let creation_request = Uuid::new_v4();
                let actual = workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        creation_request,
                        (operation, parameters.clone()),
                        bounds(),
                    )
                    .await;
                let expected = if operation == "ath.definition.create" {
                    // Saving an ATH re-reads the definition from the provider and
                    // reports it with execution and publication still unverified.
                    let reread = workers
                        .read_native_ath(
                            &scope,
                            &id,
                            &page,
                            crate::native::AthRead::WatcherDefinition(assigned),
                            bounds(),
                        )
                        .await;
                    assert_eq!(reread["status"], "OK", "{reread}");
                    for field in ["name", "query_id", "interval_minutes", "minimum_hits"] {
                        assert_eq!(reread["data"][field], parameters[field], "{field}");
                    }
                    assert_eq!(reread["data"]["active"], false);
                    json!({"status":"VERIFIED","data":{"id":assigned,"definition":reread["data"],
                        "state":"saved_and_reread","execution":"unverified","publication":"unverified"}})
                } else {
                    json!({"status":"VERIFIED","data":{"id":assigned}})
                };
                assert_eq!(actual, expected, "{actual}");
                assert_eq!(
                    workers
                        .execute_native_creation(
                            &scope,
                            &id,
                            &page,
                            creation_request,
                            (operation, parameters),
                            bounds()
                        )
                        .await["status"],
                    "REQUEST_ID_IN_USE"
                );
                assert_eq!(
                    workers
                        .native_schedule_receipt(&scope, &id, creation_request)
                        .await,
                    Some(reach_state::native_intent::TerminalReceipt::Verified)
                );
            }
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"creation-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"creationWrites":2,"validCreations":2})
            );
        }
        let (original_worker, _, original_lease, _) =
            workers.native_route(&scope, &id).await.unwrap();
        let close_peer = if work_close {
            let peer = reach_lease::work::Scope::from(
                &workers
                    .settings
                    .works
                    .open(member, "native-fixture-peer", "surviving-effect")
                    .unwrap(),
            );
            assert!(matches!(
                workers.open_for_connection(member, &peer.work, &id).await,
                SiteActivation::Ready
            ));
            let peer_page = workers
                .pages(member, &peer.work, &id)
                .await
                .unwrap()
                .remove(0);
            assert_ne!(page, peer_page);
            Some((peer, peer_page))
        } else {
            None
        };
        let answer =
            if held {
                // Poll the independent synthetic server, never an inferred timing.
                // Kill only this test's own Worker after the server has committed,
                // before it can send a local completion response.
                let mut effect_bounds = bounds();
                // Give the normal local preflight time to finish, then let the
                // actual Worker/Core deadline expire while the PUT reply is held.
                if mode == Fault::Deadline {
                    effect_bounds.deadline = Instant::now() + Duration::from_secs(8);
                }
                let effect_deadline = effect_bounds.deadline;
                let cancellation = effect_bounds.cancellation.clone();
                let execute = async {
                    if let Some(ath) = creation {
                        let (operation, parameters, _) = fixture_creation(ath);
                        workers
                            .execute_native_creation(
                                &scope,
                                &id,
                                &page,
                                request,
                                (operation, parameters),
                                effect_bounds,
                            )
                            .await
                    } else {
                        workers
                            .execute_native_schedule(
                                &scope,
                                &id,
                                &page,
                                request,
                                params.clone(),
                                effect_bounds,
                            )
                            .await
                    }
                };
                let kill = async {
                    let deadline = Instant::now() + Duration::from_secs(15);
                    loop {
                        fixture
                            .0
                            .stdin
                            .as_mut()
                            .unwrap()
                            .write_all(count_command)
                            .unwrap();
                        line.clear();
                        output.read_line(&mut line).unwrap();
                        if serde_json::from_str::<Value>(&line).unwrap()[valid_count] == 1 {
                            break;
                        }
                        assert!(Instant::now() < deadline, "fixture did not commit");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    let pending = workers
                        .settings
                        .leases
                        .scoped_native_ledger(&original_lease, &workers.settings.works, &scope)
                        .unwrap()
                        .discover_native(&key)
                        .unwrap();
                    assert_eq!(pending.len(), 1);
                    assert!(pending[0].dispatched && !pending[0].quiesced);
                    if creation.is_some() {
                        let recovered = workers
                            .settings
                            .leases
                            .scoped_native_ledger(&original_lease, &workers.settings.works, &scope)
                            .unwrap()
                            .recover_native(&key, request)
                            .unwrap()
                            .unwrap();
                        assert!(recovered.assigned_id.is_none());
                    }
                    if work_close {
                        workers
                            .settings
                            .works
                            .close(member, "native-fixture", &scope.work)
                            .unwrap();
                        let _ = workers.close_work(member, &scope.work).await;
                        assert!(!workers.settings.works.current(&scope));
                        assert!(workers.native_route(&scope, &id).await.is_none());
                    } else if worker_loss {
                        let worker = original_worker.clone();
                        assert!(tokio::task::spawn_blocking(
                            move || worker.close(CloseMode::Immediate)
                        )
                        .await
                        .unwrap());
                        assert!(
                            original_worker.native_reap_confirmed(),
                            "expected exact supervisor reap evidence"
                        );
                    } else if mode == Fault::Cancellation {
                        // Real cancellation while the server's response is held.
                        // CANCELLED IPC is not a completed effect witness.
                        cancellation.cancel();
                    } else {
                        assert!(mode == Fault::Deadline);
                        // Do not cancel or close here. The real deadline must
                        // retire the in-flight browser call on its own.
                    }
                };
                let (result, ()) = tokio::join!(execute, kill);
                if mode == Fault::Deadline {
                    assert!(
                        Instant::now() + Duration::from_millis(1500) >= effect_deadline,
                        "effect returned before actual deadline"
                    );
                    assert!(
                        !cancellation.is_cancelled(),
                        "deadline test must not inject cancellation"
                    );
                }
                result
            } else if take_control {
                use reach_gateway::viewer::{Holder, LiveSource};
                let mut tell = |word: &str| -> Value {
                    writeln!(fixture.0.stdin.as_mut().unwrap(), "{word}").unwrap();
                    line.clear();
                    output.read_line(&mut line).unwrap();
                    serde_json::from_str(&line).unwrap()
                };
                let viewer = {
                    let live = workers.live.lock().await;
                    let entry = live.values().next().unwrap();
                    live_view::Source {
                        scope: Some(scope.clone()),
                        workers: workers.me.clone(),
                        member: member.to_owned(),
                        work: scope.work.clone(),
                        site: entry.site.clone(),
                        worker: Arc::downgrade(&entry.worker),
                        control: entry.control.clone(),
                    }
                };
                let holds = async |wanted: Holder| {
                    for _ in 0..1000 {
                        if viewer.facts().holder == wanted {
                            return true;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    false
                };
                if mode == Fault::BatchTakeControl {
                    let step = json!({"op":"navigate","args":{"surface":"page","path":"/slow"}});
                    let call=workers.page_call(member,&scope.work,&id,PageCall{
                    operation:"batch".into(),page:page.clone(),
                    input:json!({"steps":vec![step;8],"then_observe":{"view":"interactive"}}),
                    deadline_ms:30000,cancellation:tokio_util::sync::CancellationToken::new(),
                });
                    let person = async {
                        let start = Instant::now();
                        while tell("visits") == 0 {
                            assert!(
                                start.elapsed() < Duration::from_secs(10),
                                "the first navigation did not start"
                            );
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        let start = Instant::now();
                        assert_eq!(viewer.take(), Ok(()));
                        assert!(holds(Holder::Person).await);
                        start.elapsed()
                    };
                    let (answer, waited) = tokio::join!(call, person);
                    eprintln!("Browser takeover waited {waited:?}");
                    assert_eq!(tell("visits"), 1, "{answer:?}");
                    assert!(waited < Duration::from_secs(4));
                    let PageOutcome::Done { body, .. } = answer else {
                        panic!("{answer:?}")
                    };
                    assert_eq!(body["status"], "PARTIAL");
                    assert_eq!(body["data"]["results"][0]["status"], "OK");
                    assert_eq!(body["data"]["stop_reason"], "HUMAN_CONTROL");
                    assert_eq!(body["data"]["not_executed"], 7);
                    assert!(body.get("observation").is_none());
                    return;
                }
                let person = async {
                    while tell("count")["validWrites"] != 1 {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    // The change is made and its answer is on the way: the person takes control now.
                    assert_eq!(viewer.take(), Ok(()));
                    let refused = workers
                        .execute_native_schedule(
                            &scope,
                            &id,
                            &page,
                            Uuid::new_v4(),
                            params.clone(),
                            bounds(),
                        )
                        .await;
                    assert_ne!(refused["status"], "VERIFIED", "{refused}");
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let facts = viewer.facts();
                    assert!(facts.holder == Holder::Taking && facts.working);
                    assert_eq!(tell("release"), json!({"released":true}));
                };
                let (answer, ()) = tokio::join!(
                    workers.execute_native_schedule(
                        &scope,
                        &id,
                        &page,
                        request,
                        params.clone(),
                        bounds()
                    ),
                    person
                );
                // It has its own answer, then control is the person's, and the product was asked once.
                assert_eq!(answer["status"], "VERIFIED", "{answer}");
                assert!(holds(Holder::Person).await, "{:?}", viewer.facts().refused);
                assert_eq!(
                    tell("count"),
                    json!({"writes":1,"validWrites":1,"minutes":8})
                );
                return;
            } else {
                workers
                    .execute_native_schedule(&scope, &id, &page, request, params.clone(), bounds())
                    .await
            };
        if let Some((peer, peer_page)) = close_peer {
            use crate::native::NativeScheduleTransport;
            use reach_gateway::mcp::{BindingReply, BindingRuntime, Identity, ToolCall};
            assert_eq!(answer, crate::work::ended(&scope.work));
            assert!(workers.discover_native_pending(&scope, &id).await.is_none());
            assert!(workers
                .discover_native_pending(&peer, &id)
                .await
                .unwrap()
                .is_empty());
            assert!(workers
                .native_schedule_receipt(&peer, &id, request)
                .await
                .is_none());
            assert_eq!(
                workers
                    .reconcile_native_schedule(&peer, &id, &peer_page, request, bounds())
                    .await["status"],
                "OUTCOME_UNKNOWN"
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"healthy\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"healthy":true})
            );
            let observed = workers
                .read_native_ath(
                    &peer,
                    &id,
                    &peer_page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(observed["status"], "OK", "{observed}");
            assert_eq!(observed["data"]["interval_minutes"], 8);

            // Drive the actual Core control transition while retaining an
            // existing fixed-account operation. The fixture does not simulate
            // successful viewer authentication or an upstream identity change.
            let old = workers.pin_native(&peer, &id).await.unwrap();
            assert!(old.current().await);
            assert!(old.control.claim_for_person());
            assert!(!old.current().await);
            old.control.returned_to_ai();
            assert!(
                !old.current().await,
                "the original operation must not revive after handback"
            );
            assert!(matches!(
                old.call(PageCall {
                    operation: "native_read".into(),
                    page: peer_page.clone(),
                    input: json!({"operation":"query.saved.list","parameters":{}}),
                    deadline_ms: 15_000,
                    cancellation: tokio_util::sync::CancellationToken::new()
                })
                .await,
                PageOutcome::Gone
            ));
            drop(old);
            let fresh = workers.pin_native(&peer, &id).await.unwrap();
            assert!(
                fresh.current().await,
                "a new operation may use the current allocation"
            );
            drop(fresh);

            // Exercise the real public Native Preview dispatch and scoped
            // Plane, not a new private surface or a mock Worker.
            let runtime = crate::runtime::CoreRuntime::new(app.auth.clone())
                .with_works(workers.settings.works.clone())
                .with_plane(Arc::new(crate::tools::CorePlane {
                    registry: workers.settings.registry.clone(),
                    workers: app.workers.clone(),
                    work: String::new(),
                }))
                .with_binding(crate::config::WorkBinding::Required)
                .with_native_reads(true);
            let identity = Identity {
                member: member.into(),
                connection: "native-fixture-peer".into(),
            };
            let preview = |arguments| {
                runtime.tool(ToolCall {
                    identity: &identity,
                    session: "fixture-session",
                    name: "native_preview_query",
                    arguments,
                    deadline: Instant::now() + Duration::from_secs(30),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                    resource_links: false,
                    correlation: "00000000-0000-4000-8000-000000000000",
                })
            };
            let args = json!({"site_id":id,"page_id":peer_page,"kind":"saved_query","id":"query-1","start":1000,"end":2000});
            let BindingReply::Status(omitted) = preview(args.clone()).await else {
                panic!("expected status")
            };
            assert_eq!(omitted["data"]["reason"], "work_session_required");
            let mut foreign = args.clone();
            foreign["work_session"] = json!(scope.work);
            let BindingReply::Status(refused) = preview(foreign).await else {
                panic!("expected status")
            };
            assert_eq!(refused["status"], "FORBIDDEN", "{refused}");
            let mut own = args;
            own["work_session"] = json!(peer.work);
            let mut crossed = own.clone();
            crossed["page_id"] = json!(page);
            let BindingReply::Status(refused) = preview(crossed).await else {
                panic!("expected status")
            };
            assert_eq!(refused["status"], "ROUTE_UNAVAILABLE", "{refused}");
            let BindingReply::Status(allowed) = preview(own.clone()).await else {
                panic!("expected status")
            };
            assert_eq!(allowed["status"], "OK", "{allowed}");
            assert_eq!(allowed["work_session"], json!(peer.work));
            assert_eq!(allowed["page_id"], json!(peer_page));
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let count: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(count["previewRequests"], 1, "{count}");
            assert_eq!(count["validPreviews"], 1, "{count}");
            eprintln!("FIXED_ACCOUNT_SCOPE_WITNESS old control epoch refused; public preview requires own work and page; one authorized read");

            let mut next = params.clone();
            next["expected_minutes"] = json!(8);
            next["interval_minutes"] = json!(9);
            let competing = workers
                .execute_native_schedule(&peer, &id, &peer_page, Uuid::new_v4(), next, bounds())
                .await;
            assert_eq!(competing["status"], "TARGET_BUSY", "{competing}");
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":1,"validWrites":1,"minutes":8})
            );
            // A same-account identity proof is scoped to the actual tenant
            // returned by DP, not to the visible account name or page.
            for (fault, expected) in [
                ("foreign-query", "FORBIDDEN"),
                ("foreign-result", "FORBIDDEN"),
                ("identity-drift", "AUTH_REQUIRED"),
            ] {
                writeln!(
                    fixture.0.stdin.as_mut().unwrap(),
                    "fixed-preview-fault {fault}"
                )
                .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"fault":fault})
                );
                let BindingReply::Status(denied) = preview(own.clone()).await else {
                    panic!("expected status")
                };
                assert_eq!(denied["status"], expected, "{fault}: {denied}");
                assert!(denied.get("data").is_none(), "{denied}");
            }
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"preview-count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            let count: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(count["previewRequests"], 2, "{count}");
            assert_eq!(count["validPreviews"], 2, "{count}");
            assert_eq!(count["writes"], 1, "{count}");
            eprintln!("FIXED_ACCOUNT_TENANT_WITNESS foreign saved-query blocked before preview, foreign result refused, same-name changed tenant refused before preview; one normal and one rejected result request, no additional effect");
            eprintln!("WORK_CLOSE_WITNESS named Work ended after committed PUT; peer read survives; no foreign recovery or duplicate PUT");
            return;
        }
        assert_eq!(
            answer["status"],
            if fault { "PENDING" } else { "VERIFIED" },
            "{answer}"
        );
        if let Some(before) = original_definition_revision {
            let after = workers
                .read_native_ath(
                    &scope,
                    &id,
                    &page,
                    crate::native::AthRead::WatcherDefinition("watcher-1"),
                    bounds(),
                )
                .await;
            assert_eq!(after["status"], "OK", "{after}");
            assert_eq!(after["data"]["interval_minutes"], 8);
            assert_ne!(
                after["data"]["definition_revision"].as_str().unwrap(),
                before
            );
        }
        if held {
            // Before the Core-owned close path publishes the reap/relay
            // receipt, even a known dead Worker cannot settle the ledger.
            let inventory = workers
                .settings
                .leases
                .scoped_native_ledger(
                    &original_lease,
                    &workers.settings.works,
                    &fixture_scope(workers, &original_lease.member),
                )
                .unwrap()
                .discover_native(&key)
                .unwrap();
            assert_eq!(inventory.len(), 1);
            // A caller that left, or whose time ran out, no longer decides whether the outcome of a sent request is
            // learned: its answer was waited for and the exchange is over. A Worker that is gone leaves it open,
            // and so does a creation whose answer never came: only that answer names what was created.
            let followed =
                creation.is_none() && matches!(mode, Fault::Cancellation | Fault::Deadline);
            assert!(inventory[0].dispatched && inventory[0].quiesced == followed);
            if worker_loss {
                assert!(workers.discover_native_pending(&scope, &id).await.is_none());
            } else {
                // Cancellation alone must not promote the row; no new effect
                // or positive readback is attempted until trusted retirement.
                let recovery = workers
                    .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                    .await;
                assert!(
                    matches!(
                        recovery["status"].as_str(),
                        Some("PENDING" | "ROUTE_UNAVAILABLE")
                    ),
                    "{recovery}"
                );
            }
            return;
        }
        let inventory = workers.discover_native_pending(&scope, &id).await.unwrap();
        if fault {
            assert_eq!(inventory.len(), 1);
            assert_eq!(inventory[0].request, request);
            assert!(inventory[0].dispatched && inventory[0].quiesced);
            assert_eq!(
                workers
                    .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                    .await["status"],
                "PENDING"
            );
        } else {
            assert!(inventory.is_empty());
        }
        assert_eq!(
            workers.native_schedule_receipt(&scope, &id, request).await,
            if fault {
                None
            } else {
                Some(reach_state::native_intent::TerminalReceipt::Verified)
            }
        );
        // A terminal ID is consumed before upstream planning, and pending
        // replay cannot dispatch. Test server counts all actual writes.
        let replay = workers
            .execute_native_schedule(&scope, &id, &page, request, params, bounds())
            .await;
        assert_eq!(
            replay["status"],
            if fault {
                "PENDING"
            } else {
                "REQUEST_ID_IN_USE"
            },
            "{replay}"
        );
        fixture
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"count\n")
            .unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"writes":1,"validWrites":1,"minutes":8})
        );
        // A private authenticated readback proves the upstream value too.
        assert!(workers
            .settings
            .store
            .begin()
            .is_ok_and(|txn| key.verify(&txn).is_ok()));
    };
    // Always close the fixture-owned allocation, including assertion failure.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(result).catch_unwind().await;
    if held {
        // A dead or cancelled worker may not snapshot/dispose, but the real close path
        // must still reap, drain, release and record the exact allocation.
        let _ = workers.close_all().await;
        assert!(workers.live.lock().await.is_empty());
    } else {
        assert!(workers.close_all().await);
    }
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    if competing || work_close || take_control {
        return;
    }
    if fault {
        // Reassemble Core from the persisted state, not an in-memory plan.
        drop(app);
        fixture
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"healthy\n")
            .unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"healthy":true})
        );
        let app = crate::assemble(
            crate::Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
        let workers = &app.workers;
        let scope = fixture_scope(workers, "fixture-member");
        let result = async {
            assert!(matches!(
                workers.open_for_connection(member, &scope.work, &id).await,
                SiteActivation::Ready
            ));
            let page = workers
                .pages(member, &scope.work, &id)
                .await
                .unwrap()
                .remove(0);
            let pending = workers.discover_native_pending(&scope, &id).await.unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].request, request);
            if let Some(ath) = creation {
                let (operation, parameters, assigned) = fixture_creation(ath);
                assert!(pending[0].dispatched && pending[0].quiesced);
                // Graceful retirement proves local quiescence, not a remote ID.
                let (_, _, lease, _) = workers.native_route(&scope, &id).await.unwrap();
                let recovered = workers
                    .settings
                    .leases
                    .scoped_native_ledger(
                        &lease,
                        &workers.settings.works,
                        &fixture_scope(workers, &lease.member),
                    )
                    .unwrap()
                    .recover_native(&key, request)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    recovered.assigned_id.as_deref(),
                    creation_receipt.then_some(assigned)
                );
                let result = workers
                    .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                    .await;
                if creation_receipt {
                    assert_eq!(result, json!({"status":"VERIFIED","data":{"id":assigned}}));
                    assert!(workers
                        .discover_native_pending(&scope, &id)
                        .await
                        .unwrap()
                        .is_empty());
                    assert_eq!(
                        workers.native_schedule_receipt(&scope, &id, request).await,
                        Some(reach_state::native_intent::TerminalReceipt::Verified)
                    );
                } else {
                    assert_eq!(result["status"], "PENDING");
                    assert!(workers
                        .native_schedule_receipt(&scope, &id, request)
                        .await
                        .is_none());
                }
                let replay = workers
                    .execute_native_creation(
                        &scope,
                        &id,
                        &page,
                        request,
                        (operation, parameters),
                        bounds(),
                    )
                    .await;
                assert_eq!(
                    replay["status"],
                    if creation_receipt {
                        "REQUEST_ID_IN_USE"
                    } else {
                        "PENDING"
                    }
                );
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"creation-count\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"creationWrites":1,"validCreations":1})
                );
                return;
            }
            assert!(pending[0].quiesced);
            if mode == Fault::Response503 {
                // Healthy transport is not sufficient: the server can return
                // the desired interval but a different definition or scope.
                // Every altered readback must keep the original reservation.
                for variant in [
                    "recipients",
                    "custom-event",
                    "default",
                    "query-reference",
                    "foreign-org",
                    "active",
                    "threshold",
                    "old-interval",
                ] {
                    writeln!(
                        fixture.0.stdin.as_mut().unwrap(),
                        "recovery-witness {variant}"
                    )
                    .unwrap();
                    line.clear();
                    output.read_line(&mut line).unwrap();
                    assert_eq!(
                        serde_json::from_str::<Value>(&line).unwrap(),
                        json!({"witness":variant})
                    );
                    let result = workers
                        .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                        .await;
                    assert_eq!(result["status"], "PENDING", "{variant}: {result}");
                    assert_eq!(
                        workers.native_schedule_receipt(&scope, &id, request).await,
                        None
                    );
                    let inventory = workers.discover_native_pending(&scope, &id).await.unwrap();
                    assert_eq!(inventory.len(), 1);
                    assert_eq!(inventory[0].request, request);
                    assert!(inventory[0].dispatched && inventory[0].quiesced);
                    fixture
                        .0
                        .stdin
                        .as_mut()
                        .unwrap()
                        .write_all(b"recovery-witness-count\n")
                        .unwrap();
                    line.clear();
                    output.read_line(&mut line).unwrap();
                    let counts: Value = serde_json::from_str(&line).unwrap();
                    assert!(
                        counts["reads"].as_u64().unwrap() > 0,
                        "variant was not observed: {variant}"
                    );
                    assert_eq!(counts["writes"], 1);
                    assert_eq!(counts["validWrites"], 1);
                    assert_eq!(counts["minutes"], 8);
                    eprintln!("RECOVERY_WITNESS {variant}: pending; one upstream PUT");
                }
                fixture
                    .0
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"recovery-witness exact\n")
                    .unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&line).unwrap(),
                    json!({"witness":"exact"})
                );
            }
            let result = workers
                .reconcile_native_schedule(&scope, &id, &page, request, bounds())
                .await;
            assert_eq!(result["status"], "VERIFIED", "{result}");
            assert!(workers
                .discover_native_pending(&scope, &id)
                .await
                .unwrap()
                .is_empty());
            assert_eq!(
                workers.native_schedule_receipt(&scope, &id, request).await,
                Some(reach_state::native_intent::TerminalReceipt::Verified)
            );
            fixture
                .0
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"count\n")
                .unwrap();
            line.clear();
            output.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"writes":1,"validWrites":1,"minutes":8})
            );
        };
        let result = std::panic::AssertUnwindSafe(result).catch_unwind().await;
        assert!(workers.close_all().await);
        if let Err(error) = result {
            std::panic::resume_unwind(error);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_workflow() {
    run_fixture(Fault::PublicSoc("normal")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_faults() {
    for mode in ["disabled", "unprovisioned", "mismatch", "lost"] {
        run_fixture(Fault::PublicSoc(mode)).await;
    }
}

/// One Work's write is opened, used, withdrawn and outlived, beside three others that ask for the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_opened_for_one_work() {
    run_fixture(Fault::PublicSoc("opened")).await;
}

/// A build nobody approved is refused with its digest. As a candidate it is read and never written, and what it answered
/// is what lets the operator approve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_build_approval() {
    for mode in ["unapproved", "candidate"] {
        run_fixture(Fault::PublicSoc(mode)).await;
    }
}

/// Somebody who has Native API and not the browser signs in to the DP and works there; the pages stay closed to them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_without_the_browser() {
    run_fixture(Fault::PublicSoc("api_only")).await;
}

/// The browser, or the whole Work, ends while the product still holds the answer to a sent comment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "synthetic loopback DP and Chromium"]
async fn public_soc_interrupted() {
    for mode in ["close", "browser"] {
        run_fixture(Fault::PublicSoc(mode)).await;
    }
}

type Execute<'a> = &'a (dyn Fn(&str, Value) -> futures_util::future::BoxFuture<'a, Value> + Sync);

/// What a product of an unknown build is asked, and what its operator can do about it. Its future is made here, so that what
/// it holds does not lie on the stack of every other fixture run.
fn unknown_build_calls<'a>(
    workers: &'a Workers,
    scope: &'a reach_lease::work::Scope,
    site: &'a str,
    mode: &'a str,
    config: &'a Path,
    operations: &'a [(&'a str, Value)],
    execute: Execute<'a>,
) -> futures_util::future::BoxFuture<'a, ()> {
    Box::pin(async move {
        let build_file = &workers.settings.native_builds;
        // Every use of the API begins with the tenant, and there the build is refused, with what it is.
        let first = execute("work.tenant.verify", json!({})).await;
        if mode == "unapproved" {
            assert_eq!(first["status"], "UNSUPPORTED_BUILD", "{first}");
            assert_eq!(
                first["data"]["build_sha256"].as_str().map(str::len),
                Some(64),
                "{first}"
            );
        } else {
            assert_eq!(first["status"], "OK", "{first}");
        }
        for (op, p) in operations {
            let answer = execute(op, p.clone()).await;
            // This product answers the list of Cases in the form of a build that is only read. How such a build answers for
            // one Case and one Alert is tested in the browser tree (`build_approval.test.mjs`).
            if mode == "candidate" && *op == "soc.case.list" {
                assert_eq!(answer["status"], "OK", "{op} {answer}");
            } else {
                // Nothing may be planned or written there, and nothing was sent.
                assert_ne!(answer["status"], "OK", "{op} {answer}");
            }
        }
        let site_origin = workers
            .pin_native(scope, site)
            .await
            .unwrap()
            .record
            .origin
            .clone();
        let held = build_file.wire(&site_origin);
        let approve = |config: &crate::Config, build: &str| {
            crate::native_builds::command(
                config,
                crate::native_builds::Request::Approve {
                    build,
                    origin: &site_origin,
                    allow: vec!["ath.create"],
                },
            )
        };
        let config = crate::Config::load(config).unwrap();
        if mode == "unapproved" {
            assert_eq!(held, json!([]));
            assert!(approve(&config, &"c".repeat(64)).is_err());
            return;
        }
        let build = held[0]["build_sha256"].as_str().unwrap().to_owned();
        // One read of the trial was answered, and the others were not: that is no approval yet.
        assert!(approve(&config, &build).is_err());
        for op in crate::native_builds::TRIAL {
            crate::native_builds::note(
                &workers.settings.store,
                &build,
                &site_origin,
                op,
                crate::now(),
            )
            .unwrap();
        }
        approve(&config, &build).unwrap();
        assert_eq!(build_file.reload().unwrap(), 1);
        assert_eq!(build_file.wire(&site_origin)[0]["stage"], "approved");
    })
}

type Ask<'a> =
    &'a (dyn Fn(&'static str, Value) -> futures_util::future::BoxFuture<'a, Value> + Sync);

/// The tools of Native API were offered to such a person, and the sign-in they need was refused with the browser.
fn api_only_calls<'a>(
    app: &'a crate::Application,
    scope: &'a reach_lease::work::Scope,
    site: &'a str,
    ask: Ask<'a>,
) -> futures_util::future::BoxFuture<'a, ()> {
    use reach_gateway::{
        mcp::{BindingRuntime, Identity},
        member::{accounts, team::Engine},
        sites::Kind,
    };
    Box::pin(async move {
        let workers = &app.workers;
        let member = scope.member.as_str();
        // A web application registered while the person still had the browser.
        let mut web = workers.settings.registry.list(member).unwrap()[0].clone();
        web.site_id = Uuid::new_v4();
        web.kind = Kind::Generic;
        web.account = None;
        web.origin = "https://web.example".into();
        web.alias = "web".into();
        let web_id = web.site_id.to_string();
        workers.settings.registry.add(member, vec![web]).unwrap();
        let allow = |off: Vec<Engine>| {
            let draft = accounts::Draft {
                id: member.into(),
                team: None,
                grade: accounts::Grade::Member,
                disabled: false,
                engines_off: off,
                desktops: None,
            };
            app.auth
                .operate_account(&accounts::Change::Update(draft), None)
                .unwrap();
        };
        allow(vec![Engine::Browser]);
        let identity = Identity {
            member: member.into(),
            connection: "native-fixture".into(),
        };
        let offered = |name: &str| app.runtime.tool_enabled(&identity, name);
        for name in [
            "execute_operation",
            "native_preview_query",
            "site_list",
            "site_login",
            "auth_status",
            "logout",
        ] {
            assert!(offered(name), "{name}");
        }
        let at = |mut args: Value| {
            args["work_session"] = json!(scope.work);
            args
        };
        for name in [
            "browser_navigate",
            "browser_observe",
            "browser_act_ref",
            "browser_capture",
            "browser_batch",
        ] {
            assert!(!offered(name), "{name}");
            // Not only hidden: a call that names it all the same reaches no page.
            let refused = ask(name, at(json!({"site_id": site}))).await;
            assert_eq!(refused["status"], "ROUTE_UNAVAILABLE", "{name} {refused}");
        }
        let cases = at(json!({"site_id":site,"operation_id":"soc.case.list",
            "parameters":{"selected_tenant_id":"tenant-a"}}));
        let v = ask("execute_operation", cases).await;
        assert_eq!(v["status"], "OK", "{v}");

        // Only the DP is there for this person, and the browser it is read through cannot be taken over to work in.
        let v = ask("site_list", at(json!({}))).await;
        let listed = v["sites"].as_array().unwrap();
        assert_eq!(listed.len(), 1, "{v}");
        assert_eq!(listed[0]["site_id"], site, "{v}");
        let v = ask("site_login", at(json!({"site_id": web_id}))).await;
        assert_ne!(v["status"], "OK", "{v}");
        assert!(!v.to_string().contains("/native-login/"), "{v}");
        assert!(matches!(
            workers.take_control(member, &scope.work, site).await,
            crate::workers::Takeover::Unavailable
        ));

        // The sign-in is gone with its browser, as after an expiry: the person is asked for it, by a page of Reach.
        assert!(workers.close_work_site(member, &scope.work, site).await);
        assert!(workers.forget_saved_sign_in(member, site));
        let v = ask("site_login", at(json!({"site_id": site}))).await;
        assert!(v.to_string().contains("/native-login/"), "{v}");
        assert_ne!(v["status"], "ROUTE_UNAVAILABLE", "{v}");

        // Without either there is no sign-in at all.
        allow(vec![Engine::Browser, Engine::Api]);
        for name in ["site_login", "execute_operation", "browser_observe"] {
            assert!(!offered(name), "{name}");
        }
        let v = ask("site_login", at(json!({"site_id": site}))).await;
        assert_eq!(v["status"], "ROUTE_UNAVAILABLE", "{v}");
        eprintln!("API_ONLY_WITNESS read without the browser, sign-in offered again after its loss, no page tool, no web application");
    })
}

#[allow(clippy::too_many_arguments)]
async fn public_fixture(
    app: &crate::Application,
    scope: &reach_lease::work::Scope,
    site: &str,
    page: &str,
    mode: &str,
    config: &Path,
    fixture: &mut Fixture,
    output: &mut BufReader<std::process::ChildStdout>,
) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use reach_gateway::{
        mcp::{BindingReply, BindingRuntime, Identity, ToolCall},
        member::console::portal::{Actor, Portal},
    };
    let workers = &app.workers;
    // Not allowed by configuration, or allowed before the write history exists: nothing may be sent either way.
    let unwritable = matches!(mode, "disabled" | "unprovisioned");
    let identity = Identity {
        member: scope.member.clone(),
        connection: "native-fixture".into(),
    };
    let call = |name, arguments| {
        app.runtime.tool(ToolCall {
            identity: &identity,
            session: "synthetic",
            name,
            arguments,
            deadline: fixture_bounds().deadline,
            cancellation: fixture_bounds().cancellation,
            resource_links: false,
            correlation: "00000000-0000-4000-8000-000000000000",
        })
    };
    let args = |op: &str, mut p: Value| {
        p["selected_tenant_id"] = json!("tenant-a");
        json!({"work_session":scope.work,"site_id":site,"page_id":page,"operation_id":op,"parameters":p})
    };
    let execute = |op: &str, p: Value| {
        let pending = call("execute_operation", args(op, p));
        async move {
            let BindingReply::Status(body) = pending.await else {
                panic!("expected status")
            };
            body
        }
    };
    if mode == "api_only" {
        let ask =
            |name: &'static str, arguments: Value| -> futures_util::future::BoxFuture<'_, Value> {
                let pending = call(name, arguments);
                Box::pin(async move {
                    let BindingReply::Status(body) = pending.await else {
                        panic!("expected status")
                    };
                    body
                })
            };
        return api_only_calls(app, scope, site, &ask).await;
    }
    let pair = |r: &Value| json!({"id":r["id"],"sha256":r["sha256"]});
    let reference = json!({"id":"12345678-1234-4123-8123-123456789aba1797468000000-YWVsbGEtc2VyLWZpeHR1cmU=","index":"aella-ser-fixture"});
    let assessment = json!({"summary":format!("Synthetic observation{}", " with a long account of it".repeat(120)),"verdict":"unknown_inconclusive","confidence":40,
        "key_findings":[{"text":"Observed","evidence":[reference]}],"supporting_evidence":[reference],"mitre_attack":[],
        "investigation_reasoning":"Fixture only","impact_assessment":"Unknown","timeline":[],"related_entities":[],"recommended_actions":[]});
    let analysis = json!({"tenant_id":"tenant-a","target":{"kind":"case","id":"case-tenant-a"},"analysis_timestamp_ms":now(),"model":"fixture","model_version":"1","assessment":assessment,"alerts":[{"alert":reference,"assessment":assessment}],"proposed_tags":["review"]});
    let case = json!({"id":"case-tenant-a"});
    let dummy = json!({"id":Uuid::new_v4(),"sha256":"a".repeat(64)});
    let lab_ath = json!({"name":"Reach lab ATH","query_id":"q-ath","interval_minutes":60,"minimum_hits":2,
        "alert":{"type":"custom_lab","fidelity":1,"severity":1}});
    let operations = [
        ("soc.case.list", json!({})),
        ("soc.case.inventory", case.clone()),
        ("soc.alert.detail", reference.clone()),
        ("soc.case.evidence", case.clone()),
        (
            "soc.analysis.admit",
            json!({"analysis":analysis,"target":dummy,"sources":[]}),
        ),
        ("soc.case.comment.plan", json!({"analysis":dummy})),
        ("soc.case.comment.write", json!({"plan":dummy})),
        ("ath.create.plan", lab_ath.clone()),
        ("ath.create", json!({"plan":dummy})),
        (
            "change.plan",
            json!({"object":"ath","action":"enable","id":"c".repeat(24)}),
        ),
        ("change.apply", json!({"plan":dummy})),
    ];
    if matches!(mode, "unapproved" | "candidate") {
        let execute = |op: &str, p: Value| -> futures_util::future::BoxFuture<'_, Value> {
            Box::pin(execute(op, p))
        };
        return unknown_build_calls(workers, scope, site, mode, config, &operations, &execute)
            .await;
    }
    let writes = |op: &str| matches!(op, "soc.case.comment.write" | "ath.create" | "change.apply");
    // The rules of the tenant stand behind the same doors as its Cases.
    let mut operations = Vec::from(operations);
    operations.extend([
        ("ath.inventory", json!({})),
        ("ath.detail", json!({"id":"c".repeat(24)})),
        (
            "ath.lifecycle",
            json!({"id":"c".repeat(24),"desired_active":false}),
        ),
        ("query.inventory", json!({})),
        ("query.detail", json!({"id":"q-ath"})),
        ("alert_type.inventory", json!({})),
    ]);
    let registry = &workers.settings.works;
    let peer = registry.open(&scope.member, "other", "peer").unwrap();
    let closed = registry
        .open(&scope.member, &identity.connection, "closed")
        .unwrap();
    registry
        .close(&scope.member, &identity.connection, &closed.id)
        .unwrap();
    let off = crate::runtime::CoreRuntime::new(app.auth.clone())
        .with_works(registry.clone())
        .with_plane(Arc::new(crate::tools::CorePlane {
            registry: workers.settings.registry.clone(),
            workers: workers.clone(),
            work: String::new(),
        }));
    let stranger = Identity {
        member: "fixture-peer-member".into(),
        connection: identity.connection.clone(),
    };
    let control = workers
        .pin_native(scope, site)
        .await
        .unwrap()
        .control
        .clone();
    let dispatches = || control.native_dispatches.load(Ordering::SeqCst);
    let before = dispatches();
    for (op, p) in &operations {
        let request = args(op, p.clone());
        for (rt, who, code) in [
            (&off, &identity, "ROUTE_UNAVAILABLE"),
            (app.runtime.as_ref(), &stranger, "NOT_FOUND"),
        ] {
            let BindingReply::Status(v) = rt
                .tool(ToolCall {
                    identity: who,
                    session: "synthetic",
                    name: "execute_operation",
                    arguments: request.clone(),
                    deadline: fixture_bounds().deadline,
                    cancellation: fixture_bounds().cancellation,
                    resource_links: false,
                    correlation: "00000000-0000-4000-8000-000000000000",
                })
                .await
            else {
                panic!()
            };
            assert_eq!(v["status"], code, "{op} {v}");
        }
        for (work, code) in [(&peer.id, "FORBIDDEN"), (&closed.id, "NOT_FOUND")] {
            let mut crossed = request.clone();
            crossed["work_session"] = json!(work);
            let BindingReply::Status(v) = call("execute_operation", crossed).await else {
                panic!()
            };
            assert_eq!(v["status"], code, "{op} {v}");
        }
        let mut stale = scope.clone();
        stale.generation += 1;
        assert_eq!(
            workers
                .public_soc(&stale, &request, Value::Null, fixture_bounds())
                .await["data"]["reason"],
            "work_session_ended"
        );
        let mut extra = p.clone();
        extra["extra"] = json!(true);
        assert_eq!(execute(op, extra).await["status"], "INVALID_INPUT");
        assert_eq!(
            execute(&format!("internal.{op}"), p.clone()).await["status"],
            "INVALID_INPUT"
        );
        if unwritable && writes(op) {
            let denied = execute(op, p.clone()).await;
            assert_eq!(denied["status"], "WRITE_NOT_ENABLED", "{op} {denied}");
        }
        assert_eq!(dispatches(), before, "{op} reached the Worker");
    }
    // Whether the account has a tenant is asked before the first read of it. One it does not have stays refused, by name.
    for op in ["soc.case.list", "soc.alert.list"] {
        let mut absent = args(op, json!({}));
        absent["parameters"]["selected_tenant_id"] = json!("tenant-absent");
        let BindingReply::Status(v) = call("execute_operation", absent).await else {
            panic!()
        };
        assert_eq!(v["status"], "FORBIDDEN", "{op} {v}");
        assert_eq!(
            v["data"]["reason"], "tenant_not_available_to_this_dp_account",
            "{v}"
        );
    }
    assert_eq!(dispatches(), before + 2, "only the tenant was asked about");
    // The first read of a Work needs no separate verification, and no page to be named.
    let mut first = args("soc.case.list", json!({}));
    first.as_object_mut().unwrap().remove("page_id");
    let BindingReply::Status(v) = call("execute_operation", first).await else {
        panic!()
    };
    assert_eq!(v["status"], "OK", "{v}");
    assert_eq!(v["page_id"], page, "{v}");
    let v = execute("soc.alert.list", json!({"limit":1})).await;
    assert_eq!(v["status"], "OK", "{v}");
    assert_eq!(v["data"]["total"], 2, "{v}");
    assert_eq!(v["data"]["items"][0]["alert"]["id"], "lab-newer", "{v}");
    assert_eq!(v["data"]["next_offset"], 1, "{v}");
    let verified = execute("work.tenant.verify", json!({})).await;
    assert_eq!(verified["status"], "OK", "{verified}");
    assert_eq!(
        verified["data"]["access"], "decided_by_the_dp_on_each_request",
        "{verified}"
    );
    assert_eq!(verified["data"]["permissions"], "not_verified");
    let before = dispatches();
    for (op, p) in &operations {
        let mut foreign = args(op, p.clone());
        foreign["parameters"]["selected_tenant_id"] = json!("tenant-b");
        if op == &"soc.analysis.admit" {
            foreign["parameters"]["analysis"]["tenant_id"] = json!("tenant-b");
        }
        let BindingReply::Status(v) = call("execute_operation", foreign).await else {
            panic!()
        };
        assert_eq!(
            v["status"],
            if writes(op) {
                "WRITE_NOT_ENABLED"
            } else {
                "FORBIDDEN"
            },
            "{op} {v}"
        );
        if !writes(op) {
            assert_eq!(v["data"]["reason"], "work_has_another_tenant", "{op} {v}");
        }
        assert_eq!(dispatches(), before, "{op} dispatched for a foreign tenant");
    }
    let read = |out: &mut BufReader<std::process::ChildStdout>| {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    let stdin = fixture.0.stdin.as_mut().unwrap();
    writeln!(stdin, "public-comment {mode}").unwrap();
    assert_eq!(read(output)["ready"], true);
    let hour = 3_600_000;
    let end = now() / hour * hour;
    let count = |arguments: Value| {
        let mut arguments = arguments;
        for (key, value) in [
            ("work_session", json!(scope.work)),
            ("site_id", json!(site)),
        ] {
            arguments[key] = value;
        }
        let pending = call("native_preview_query", arguments);
        async move {
            let BindingReply::Status(body) = pending.await else {
                panic!("expected status")
            };
            body
        }
    };
    if mode == "normal" {
        // What the tenant has to detect with, and what it finds. The other tenant's query is not told.
        let v = execute("query.inventory", json!({})).await;
        assert_eq!(v["status"], "OK", "{v}");
        let listed: Vec<_> = v["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| (q["id"].clone(), q["previewable"].clone()))
            .collect();
        assert_eq!(
            json!(listed),
            json!([["q-ath", true], ["q-old", false]]),
            "{v}"
        );
        assert_eq!(v["data"]["items"][0]["data_source"], json!(["aella-adr-*"]));
        let v = execute("query.detail", json!({"id":"q-ath"})).await;
        assert_eq!(
            v["data"]["query"]["conditions"]["conditions"][0]["field"], "dstport",
            "{v}"
        );
        let v = execute("alert_type.inventory", json!({})).await;
        assert_eq!(v["data"]["items"][0]["name"], "custom_lab", "{v}");
        // A whole day, in the tenant this Work reads, without naming it and without naming the page.
        let day = json!({"kind":"saved_query","id":"q-ath","start":end-24*hour,"end":end});
        let v = count(day.clone()).await;
        assert_eq!(v["status"], "OK", "{v}");
        assert_eq!(v["data"]["reported_total"], 25, "{v}");
        assert_eq!(v["data"]["completeness"], "verified", "{v}");
        assert_eq!(v["data"]["selected_tenant_id"], "tenant-a", "{v}");
        let mut foreign = day.clone();
        foreign["selected_tenant_id"] = json!("tenant-b");
        let v = count(foreign).await;
        assert_eq!(v["status"], "FORBIDDEN", "{v}");
        assert_eq!(v["data"]["reason"], "work_has_another_tenant", "{v}");
        let mut old = day.clone();
        old["id"] = json!("q-gone");
        assert_eq!(count(old).await["status"], "NOT_OBSERVED");
        let mut long = day;
        long["start"] = json!(end - 8 * 24 * hour);
        assert_eq!(count(long).await["data"]["reason"], "invalid:window");
    }
    if !matches!(mode, "close" | "browser") {
        // A person sees the plan first. Planning alone changes nothing.
        let plan = execute("ath.create.plan", lab_ath.clone()).await;
        assert_eq!(plan["status"], "OK", "{plan}");
        assert_eq!(plan["data"]["effect"], "none");
        assert_eq!(plan["data"]["preview"]["active"], false);
        assert_eq!(plan["data"]["preview"]["tenants"], json!(["tenant-a"]));
        assert_eq!(plan["data"]["write_enabled"], !unwritable);
        // The rule looks where its query looks, and its Alert Type is there.
        assert_eq!(
            plan["data"]["preview"]["data_source"],
            json!(["aella-adr-*"])
        );
        assert_eq!(plan["data"]["preview"]["alert_type"]["state"], "available");
        let mut untyped = lab_ath.clone();
        untyped["alert"]["type"] = json!("custom_missing");
        let v = execute("ath.create.plan", untyped).await;
        assert_eq!(v["status"], "NOT_OBSERVED", "{v}");
        assert_eq!(
            v["data"]["reason"], "alert_type_not_found_in_this_tenant",
            "{v}"
        );
        writeln!(stdin, "ath-create-count").unwrap();
        assert_eq!(read(output), json!({"writes":0,"rows":0}));
        let create = json!({"plan":pair(&plan["data"]["plan"])});
        let mut wrong = create.clone();
        wrong["plan"]["sha256"] = json!("0".repeat(64));
        if !unwritable {
            assert_eq!(
                execute("ath.create", wrong).await["status"],
                "ARTIFACT_UNAVAILABLE"
            );
        }
        let answer = execute("ath.create", create.clone()).await;
        let mut recover = create.clone();
        recover["recover_only"] = json!(true);
        match mode {
            "normal" => {
                assert_eq!(answer["status"], "OK", "{answer}");
                assert_eq!(answer["data"]["id"], "ath-created");
                assert_eq!(answer["data"]["active"], false);
                assert_eq!(answer["data"]["readback"], "VERIFIED");
                assert_eq!(
                    execute("ath.create", create).await["status"],
                    "REQUEST_ID_IN_USE"
                );
                assert_eq!(
                    execute("ath.create.plan", lab_ath.clone()).await["status"],
                    "CONFLICT"
                );
            }
            "disabled" | "unprovisioned" => {
                assert_eq!(answer["status"], "WRITE_NOT_ENABLED", "{answer}")
            }
            _ => {
                assert_eq!(answer["status"], "OUTCOME_UNKNOWN", "{answer}");
                assert_eq!(
                    execute("ath.create", create).await["status"],
                    "OUTCOME_UNKNOWN"
                );
                assert_eq!(
                    execute("ath.create", recover).await["status"],
                    "OUTCOME_UNKNOWN"
                );
            }
        }
        writeln!(stdin, "ath-create-count").unwrap();
        let sent = u64::from(!unwritable);
        assert_eq!(read(output), json!({"writes":sent,"rows":sent}));
        if mode == "normal" {
            // A creation receipt is never a change receipt and the other way round.
            let cross = json!({"plan":pair(&plan["data"]["plan"])});
            assert_eq!(execute("change.apply", cross).await["status"], "FORBIDDEN");
            // The created ATH through its whole life. Every step is one planned request and one positive readback.
            let id = "c".repeat(24);
            let change = |action: &str, more: Value| {
                let mut p = json!({"object":"ath","action":action,"id":id});
                p.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                p
            };
            // The product refuses one request. The caller reads why, and the unchanged object is free for the next plan.
            let plan = execute(
                "change.plan",
                change("edit", json!({"set":{"minimum_hits":4}})),
            )
            .await;
            writeln!(stdin, "ath-change-count refuse").unwrap();
            read(output);
            let v = execute("change.apply", json!({"plan":pair(&plan["data"]["plan"])})).await;
            assert_eq!(v["status"], "UPSTREAM_REFUSED", "{v}");
            assert_eq!(v["data"]["product_message"], "lab refusal");
            let v = execute("ath.detail", json!({"id":id})).await;
            assert_eq!(v["status"], "OK", "{v}");
            assert_eq!(v["data"]["items"][0]["logical_id"], "ath-created", "{v}");
            assert_eq!(v["data"]["definition"]["interval_minutes"], 60, "{v}");
            assert_eq!(v["data"]["definition"]["minimum_hits"], 2, "{v}");
            assert_eq!(v["data"]["definition"]["active"], false, "{v}");
            assert_eq!(v["data"]["queries"][0]["name"], "Lab query", "{v}");
            assert_eq!(v["data"]["history"]["state"], "read", "{v}");
            let v = count(json!({"kind":"ath","id":id,"start":end-24*hour,"end":end})).await;
            assert_eq!(v["data"]["threshold_met"], true, "{v}");
            assert_eq!(v["data"]["minimum_hits"], 2, "{v}");
            for (n, (action, more, lost)) in [
                (
                    "edit",
                    json!({"set":{"interval_minutes":30,"minimum_hits":5}}),
                    false,
                ),
                ("run", json!({}), false),
                ("clone", json!({"name":"Reach lab ATH copy"}), false),
                // The answer of an applied change can be lost. The readback decides, nothing is sent again.
                ("enable", json!({}), true),
                ("disable", json!({}), false),
                ("delete", json!({}), false),
            ]
            .into_iter()
            .enumerate()
            {
                let plan = execute("change.plan", change(action, more)).await;
                assert_eq!(plan["status"], "OK", "{action} {plan}");
                assert_eq!(plan["data"]["effect"], "none");
                assert_eq!(plan["data"]["write_enabled"], true);
                assert_eq!(plan["data"]["preview"]["action"], action);
                writeln!(
                    stdin,
                    "ath-change-count {}",
                    if lost { "lose" } else { "keep" }
                )
                .unwrap();
                assert_eq!(read(output)["changes"], n, "{action} planned only");
                let apply = json!({"plan":pair(&plan["data"]["plan"])});
                let v = execute("change.apply", apply.clone()).await;
                assert_eq!(v["status"], "OK", "{action} {v}");
                assert_eq!(v["data"]["readback"], "VERIFIED");
                assert_eq!(v["data"]["action"], action);
                if action == "clone" {
                    assert_eq!(v["data"]["assigned_id"], "ath-clone");
                }
                // The caller finds this very run, with its hits and emitted events, in the history of `ath.lifecycle`.
                let seen = &v["data"]["observed_run"];
                assert_eq!(seen["run_id_sha256"].is_string(), action == "run", "{v}");
                assert_eq!(
                    execute("change.apply", apply).await["status"],
                    "REQUEST_ID_IN_USE"
                );
                writeln!(stdin, "ath-change-count keep").unwrap();
                let now = read(output);
                assert_eq!(now["changes"], n + 1, "{action} sent once");
                assert_eq!(now["active"], json!(action == "enable"));
                if action == "enable" {
                    for refused in ["edit", "delete"] {
                        let more = if refused == "edit" {
                            json!({"set":{"minimum_hits":6}})
                        } else {
                            json!({})
                        };
                        assert_eq!(
                            execute("change.plan", change(refused, more)).await["status"],
                            "MUST_BE_INACTIVE"
                        );
                    }
                }
            }
            assert_eq!(
                execute("change.plan", change("enable", json!({}))).await["status"],
                "NOT_OBSERVED"
            );
            // An Alert takes one field per request. Its first readback still shows the old record.
            let alert = |more: Value| {
                let mut p = json!({"object":"alert","id":"lab-alert","index":"aella-ser-2026.12.22-tenant-a"});
                p.as_object_mut()
                    .unwrap()
                    .extend(more.as_object().unwrap().clone());
                p
            };
            for (n, (more, lost, status, tags)) in [
                (
                    json!({"action":"status","status":"In Progress"}),
                    false,
                    "In Progress",
                    json!(["keep"]),
                ),
                (
                    json!({"action":"tag","add":"reach lab"}),
                    true,
                    "In Progress",
                    json!(["keep", "reach lab"]),
                ),
                (
                    json!({"action":"tag","remove":"reach lab"}),
                    false,
                    "In Progress",
                    json!(["keep"]),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let plan = execute("change.plan", alert(more.clone())).await;
                assert_eq!(plan["status"], "OK", "{more} {plan}");
                writeln!(
                    stdin,
                    "ath-change-count {}",
                    if lost { "lose" } else { "keep" }
                )
                .unwrap();
                read(output);
                let apply = json!({"plan":pair(&plan["data"]["plan"])});
                let v = execute("change.apply", apply.clone()).await;
                assert_eq!(v["status"], "OK", "{more} {v}");
                assert_eq!(v["data"]["readback"], "VERIFIED");
                assert_eq!(
                    execute("change.apply", apply).await["status"],
                    "REQUEST_ID_IN_USE"
                );
                writeln!(stdin, "alert-change-count").unwrap();
                assert_eq!(
                    read(output),
                    json!({"changes":n + 1,"status":status,"tags":tags})
                );
            }
            assert_eq!(
                execute(
                    "change.plan",
                    alert(json!({"action":"status","status":"In Progress"}))
                )
                .await["status"],
                "UNCHANGED"
            );
            // A new Alert type is named by the product's reply, and one nothing uses can go again.
            for (n, (p, present)) in [
                (
                    json!({"object":"alert_type","action":"create","name":"Reach lab type","stage":"Exploration",
                        "tactic":"Discovery","technique":"Application Window Discovery"}),
                    true,
                ),
                (
                    json!({"object":"alert_type","action":"delete","id":"custom_reach_lab"}),
                    false,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let plan = execute("change.plan", p.clone()).await;
                assert_eq!(plan["status"], "OK", "{p} {plan}");
                let v = execute(
                    "change.apply",
                    json!({"plan":pair(&plan["data"]["plan"])}),
                )
                .await;
                assert_eq!(v["status"], "OK", "{p} {v}");
                assert_eq!(v["data"]["readback"], "VERIFIED");
                if present {
                    assert_eq!(v["data"]["assigned_id"], "custom_reach_lab");
                    assert_eq!(execute("change.plan", p).await["status"], "CONFLICT");
                }
                writeln!(stdin, "type-change-count").unwrap();
                assert_eq!(read(output), json!({"changes":n + 1,"present":present}));
            }
            // Confirmed plans give their slots back: one session applies more changes than it can hold files.
            for n in 0..18 {
                let status = if n % 2 == 0 { "Ignored" } else { "New" };
                let plan = execute(
                    "change.plan",
                    alert(json!({"action":"status","status":status})),
                )
                .await;
                assert_eq!(plan["status"], "OK", "{n} {plan}");
                let v = execute("change.apply", json!({"plan":pair(&plan["data"]["plan"])})).await;
                assert_eq!(v["status"], "OK", "{n} {v}");
            }
        }
    }
    if mode == "normal" {
        for (op, p) in &operations[..3] {
            let v = execute(op, p.clone()).await;
            assert_eq!(v["status"], "OK", "{op} {v}");
            let open = &v["data"]["writeback"]["alert"]["public_writable_fields"];
            assert_eq!(*open, json!(["status", "tags"]), "{op}");
        }
        let mut src = reference.clone();
        src["include_source"] = json!(true);
        let raw = execute("soc.alert.detail", src).await;
        assert_eq!(raw["status"], "OK", "{raw}");
        assert!(raw["data"]["sha256"].is_string());
    }
    let evidence = execute("soc.case.evidence", case).await;
    assert_eq!(evidence["status"], "OK", "{evidence}");
    let inventory = &evidence["data"]["target_receipt"];
    let bundle = &evidence["data"]["source_receipts"][0];
    if mode == "normal" {
        let id = bundle["id"].as_str().unwrap();
        let uri = format!("isoc-artifact://download/{}/{site}/{id}", scope.work);
        assert_eq!(bundle["uri"], uri);
        let fetch = json!({"work_session":scope.work,"site_id":site,"id":id});
        let BindingReply::Result(result) = call("artifact_fetch", fetch.clone()).await else {
            panic!("expected resource")
        };
        let resource = &result["content"][0]["resource"];
        assert_eq!(resource["uri"], format!("{uri}?offset=0"));
        assert_eq!(result["structuredContent"]["uri"], uri);
        let BindingReply::Result(view) = call("artifact_view", fetch.clone()).await else {
            panic!("expected JSON resource")
        };
        assert_eq!(view["content"][0]["resource"]["uri"], uri);
        assert_eq!(view["content"][0]["resource"]["blob"], resource["blob"]);
        let bytes = STANDARD.decode(resource["blob"].as_str().unwrap()).unwrap();
        assert_eq!(bundle["sha256"], format!("{:x}", Sha256::digest(&bytes)));
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["work_session"], scope.work);
        assert_eq!(doc["parameters"]["selected_tenant_id"], "tenant-a");
        assert_eq!(
            doc["request_sha256"],
            format!(
                "{:x}",
                Sha256::digest(
                    serde_json::to_vec(
                        &json!({"operation":doc["operation"],"parameters":doc["parameters"]})
                    )
                    .unwrap()
                )
            )
        );
        for who in [
            &stranger,
            &Identity {
                member: scope.member.clone(),
                connection: "other".into(),
            },
        ] {
            let BindingReply::Status(v) = app
                .runtime
                .tool(ToolCall {
                    identity: who,
                    session: "synthetic",
                    name: "artifact_fetch",
                    arguments: fetch.clone(),
                    deadline: fixture_bounds().deadline,
                    cancellation: fixture_bounds().cancellation,
                    resource_links: false,
                    correlation: "00000000-0000-4000-8000-000000000000",
                })
                .await
            else {
                panic!()
            };
            assert!(matches!(
                v["status"].as_str(),
                Some("NOT_FOUND" | "FORBIDDEN")
            ));
        }
        let sibling = registry
            .open(&scope.member, &identity.connection, "separate")
            .unwrap();
        let mut other = fetch.clone();
        other["work_session"] = json!(sibling.id);
        let BindingReply::Status(refused) = call("artifact_fetch", other).await else {
            panic!("cross-Work resource")
        };
        assert_eq!(refused["status"], "ARTIFACT_UNAVAILABLE");
        let portal = crate::runtime::portal::MemberPortal {
            runtime: app.runtime.clone(),
            workers: workers.clone(),
            enrollment: app.enrollment.clone(),
        };
        let actor = Actor {
            member: scope.member.clone(),
            fingerprint: app.auth.scope_access(&scope.member).unwrap(),
            cancelled: fixture_bounds().cancellation,
        };
        assert!(portal
            .files(&actor)
            .await
            .unwrap()
            .iter()
            .any(|f| f.scope.work == scope.work && f.scope.id == id && f.sha == bundle["sha256"]));
        let prefix = execute(
            "soc.case.evidence",
            json!({"target":pair(inventory),"sources":[pair(bundle)],"resume":false}),
        )
        .await;
        assert_eq!(prefix["status"], "OK", "{prefix}");
    }
    let mut analysis = analysis;
    analysis["analysis_timestamp_ms"] = json!(now());
    let admitted = execute(
        "soc.analysis.admit",
        json!({"target":pair(inventory),"sources":[pair(bundle)],"analysis":analysis}),
    )
    .await;
    assert_eq!(admitted["status"], "OK", "{admitted}");
    for k in ["analysis", "review", "handoff"] {
        assert!(admitted["data"][k]["sha256"].is_string())
    }
    let plan = execute(
        "soc.case.comment.plan",
        json!({"analysis":pair(&admitted["data"]["analysis"])}),
    )
    .await;
    assert_eq!(plan["status"], "OK", "{plan}");
    writeln!(stdin, "case-comment-count").unwrap();
    assert_eq!(read(output)["writes"], 0);
    let write = json!({"plan":pair(&plan["data"]["plan"])});
    if mode == "normal" {
        let before = dispatches();
        let mut changed = write.clone();
        changed["plan"]["sha256"] = json!("0".repeat(64));
        assert_eq!(
            execute("soc.case.comment.write", changed).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        assert_eq!(
            execute("soc.case.comment.write", json!({"plan":pair(inventory)})).await["status"],
            "FORBIDDEN"
        );
        assert_eq!(dispatches(), before);
    }
    let submit = || execute("soc.case.comment.write", write.clone());
    let (sent, cited) = (dispatches(), 1);
    let answer = if matches!(mode, "close" | "browser") {
        let runtime = app.runtime.clone();
        let arguments = args("soc.case.comment.write", write.clone());
        let pending = async move {
            let who = Identity {
                member: "fixture-member".into(),
                connection: "native-fixture".into(),
            };
            let BindingReply::Status(v) = runtime
                .tool(ToolCall {
                    identity: &who,
                    session: "synthetic",
                    name: "execute_operation",
                    arguments,
                    deadline: fixture_bounds().deadline,
                    cancellation: fixture_bounds().cancellation,
                    resource_links: false,
                    correlation: "00000000-0000-4000-8000-000000000000",
                })
                .await
            else {
                panic!()
            };
            v
        };
        let close = async {
            tokio::task::block_in_place(|| assert_eq!(read(output)["posted"], true));
            if mode == "close" {
                registry
                    .close(&scope.member, &identity.connection, &scope.work)
                    .unwrap();
            } else {
                let worker = workers
                    .pin_native(scope, site)
                    .await
                    .unwrap()
                    .worker
                    .clone();
                assert!(
                    tokio::task::spawn_blocking(move || worker.close(CloseMode::Immediate))
                        .await
                        .unwrap()
                );
            }
            writeln!(stdin, "release-comment").unwrap();
        };
        let handle = tokio::spawn(pending);
        close.await;
        handle.await.unwrap()
    } else {
        submit().await
    };
    match mode {
        "normal" => {
            assert_eq!(answer["status"], "OK", "{answer}");
            // Admission, each cited source, the plan, the send and the readback. The Case is not read on top of that:
            // the plan and the send both compare it with the approved one.
            assert_eq!(dispatches() - sent, 4 + cited, "{answer}");
            assert_eq!(answer["data"]["id"], "fixture-ai-comment");
            assert_eq!(submit().await["status"], "REQUEST_ID_IN_USE");
        }
        "disabled" | "unprovisioned" => {
            assert_eq!(answer["status"], "WRITE_NOT_ENABLED", "{answer}")
        }
        "close" | "browser" => Box::pin(async {
            let request = plan["data"]["request_id"].clone();
            if mode == "close" {
                assert_eq!(answer["data"]["reason"], "work_session_ended");
            } else {
                assert_eq!(answer["status"], "OUTCOME_UNKNOWN", "{answer}");
                assert_eq!(answer["data"]["request_id"], request, "{answer}");
            }
            let mut by_id = json!({"request_id":request,"recover_only":true});
            // Another Work of the same person, as after a new chat. The first one is still open in one of the two cases.
            let next = registry
                .open(&scope.member, &identity.connection, "after")
                .unwrap();
            assert!(matches!(
                workers
                    .open_for_connection(&scope.member, &next.id, site)
                    .await,
                SiteActivation::Ready
            ));
            let next_page = workers
                .pages(&scope.member, &next.id, site)
                .await
                .unwrap()
                .remove(0);
            let elsewhere = |op: &str, mut p: Value| {
                p["selected_tenant_id"] = json!("tenant-a");
                let pending = call(
                    "execute_operation",
                    json!({"work_session":next.id,"site_id":site,"page_id":next_page,"operation_id":op,"parameters":p}),
                );
                async move {
                    let BindingReply::Status(body) = pending.await else {
                        panic!("expected status")
                    };
                    body
                }
            };
            assert_eq!(
                elsewhere("work.tenant.verify", json!({})).await["status"],
                "OK"
            );
            if mode == "browser" {
                // The Work that sent it is open, so it settles its own request. Its browser is opened again first.
                let refused = elsewhere("soc.case.comment.write", by_id.clone()).await;
                assert_eq!(refused["status"], "FORBIDDEN", "{refused}");
                workers
                    .close_work_site(&scope.member, &scope.work, site)
                    .await;
                assert!(matches!(
                    workers
                        .open_for_connection(&scope.member, &scope.work, site)
                        .await,
                    SiteActivation::Ready
                ));
            } else {
                workers.close_work(&scope.member, &scope.work).await;
            }
            let page = if mode == "browser" {
                workers
                    .pages(&scope.member, &scope.work, site)
                    .await
                    .unwrap()
                    .remove(0)
            } else {
                String::new()
            };
            let again = |op: &'static str, mut p: Value| {
                let next = &elsewhere;
                let (page, call, scope) = (&page, &call, &scope);
                async move {
                    if mode == "close" {
                        return next(op, p).await;
                    }
                    p["selected_tenant_id"] = json!("tenant-a");
                    let BindingReply::Status(body) = call(
                        "execute_operation",
                        json!({"work_session":scope.work,"site_id":site,"page_id":page,"operation_id":op,"parameters":p}),
                    )
                    .await
                    else {
                        panic!("expected status")
                    };
                    body
                }
            };
            if mode == "browser" {
                assert_eq!(again("work.tenant.verify", json!({})).await["status"], "OK");
            }
            // The plan went with the browser that made it. The request ID did not.
            let mut old = write.clone();
            old["recover_only"] = json!(true);
            let gone = again("soc.case.comment.write", old).await;
            assert_eq!(gone["status"], "ARTIFACT_UNAVAILABLE", "{gone}");
            // Not there, or there twice: neither is an answer.
            for (fault, back) in [
                ("hide-comment", "show-comment"),
                ("duplicate-comment", "single-comment"),
            ] {
                writeln!(stdin, "{fault}").unwrap();
                read(output);
                let v = again("soc.case.comment.write", by_id.clone()).await;
                assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{fault} {v}");
                assert_eq!(v["data"]["request_id"], request, "{v}");
                writeln!(stdin, "{back}").unwrap();
                read(output);
                if fault == "hide-comment" {
                    // `show-comment` also adds a later note. Keep the pair under test at its fixed places.
                    writeln!(stdin, "case-comment-count").unwrap();
                    assert_eq!(read(output)["comments"].as_array().unwrap().len(), 3);
                    writeln!(stdin, "single-comment").unwrap();
                    read(output);
                }
            }
            // The operation has to be the recorded one, and a foreign ID says nothing.
            let v = again("change.apply", by_id.clone()).await;
            assert_eq!(v["status"], "FORBIDDEN", "{v}");
            by_id["request_id"] = json!(Uuid::new_v4());
            let v = again("soc.case.comment.write", by_id.clone()).await;
            assert_eq!(v["status"], "NOT_OBSERVED", "{v}");
            by_id["request_id"] = request.clone();
            // Neither a worker lost before the response nor a later matching comment supplies the DP receipt.
            for _ in 0..2 {
                let v = again("soc.case.comment.write", by_id.clone()).await;
                assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{v}");
                assert_eq!(v["data"]["request_id"], request);
                assert!(v["data"].get("readback").is_none());
            }
        }).await,
        // An identical comment can be written from a different session.
        "lost" => {
            assert_eq!(answer["status"], "OUTCOME_UNKNOWN", "{answer}");
            assert_eq!(answer["data"]["observed_id"], "fixture-ai-comment");
            assert_eq!(submit().await["status"], "OUTCOME_UNKNOWN");
            let mut recover=write.clone();
            recover["recover_only"]=json!(true);
            assert_eq!(execute("soc.case.comment.write",recover).await["status"],"OUTCOME_UNKNOWN");
        }
        _ => {
            assert_eq!(answer["status"], "OUTCOME_UNKNOWN", "{answer}");
            assert_eq!(answer["data"]["request_id"], plan["data"]["request_id"]);
            assert_eq!(submit().await["status"], "OUTCOME_UNKNOWN");
            let mut recover = write.clone();
            recover["recover_only"] = json!(true);
            let v = execute("soc.case.comment.write", recover).await;
            assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{v}");
            let by_id = json!({"request_id":plan["data"]["request_id"],"recover_only":true});
            let v = execute("soc.case.comment.write", by_id.clone()).await;
            assert_eq!(v["status"], "OUTCOME_UNKNOWN", "{v}");
            let mut posting = by_id;
            posting["recover_only"] = json!(false);
            let v = execute("soc.case.comment.write", posting).await;
            assert_eq!(v["status"], "INVALID_INPUT", "{v}");
        }
    }
    writeln!(stdin, "case-comment-count").unwrap();
    assert_eq!(read(output)["writes"], u64::from(!unwritable));
}

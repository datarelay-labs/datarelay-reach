//! Same-origin member projection. No principal, path or worker capability crosses this boundary.
use super::*;
use crate::tools::{ArtifactAnswer, ArtifactOp};
use axum::{http::StatusCode, routing::post};
use reach_artifact::{ReadOptions, ReadOutcome, FILE_CHUNK};

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    List,
    Acquire {
        work_session: String,
        site_id: String,
        id: String,
        offset: i64,
    },
    Delete {
        work_session: String,
        site_id: String,
        id: String,
    },
    Retain {
        work_session: String,
        site_id: String,
        id: String,
    },
}

pub(super) fn router(
    auth: MemberAuth,
    workers: Arc<Workers>,
    works: Arc<WorkRegistry>,
    desktop: Option<desktop::Desktop>,
) -> Router {
    Router::new().route(
        "/native-login/member/work-artifacts",
        post(move |headers: HeaderMap, Json(action): Json<Action>| {
            let (auth, workers, works, desktop) = (
                auth.clone(),
                workers.clone(),
                works.clone(),
                desktop.clone(),
            );
            handle(auth, workers, works, desktop, headers, action)
        }),
    )
}

async fn handle(
    auth: MemberAuth,
    workers: Arc<Workers>,
    works: Arc<WorkRegistry>,
    desktop: Option<desktop::Desktop>,
    headers: HeaderMap,
    action: Action,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    if !auth.same_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let member = auth.identify(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let vault = workers.evidence();
    let missing = StatusCode::NOT_FOUND;
    let failed = StatusCode::SERVICE_UNAVAILABLE;
    let value = match action {
        Action::List => {
            let rows = works.owner_projection(&member).map_err(|_| failed)?;
            let mut items: Vec<_> = vault
                .items(&member, "")
                .iter()
                .map(artifacts::owner_item)
                .collect();
            items.extend(workers.owner_captures(&member).await);
            if let Some(service) = &desktop {
                items.extend(service.manager.owner_captures(&member));
            }
            json!({"works":rows,"artifacts":items})
        }
        Action::Delete {
            work_session,
            site_id,
            id,
        } => {
            if site_id.is_empty()
                || !vault
                    .delete_owned(&member, &work_session, &site_id, &id)
                    .map_err(|_| failed)?
            {
                return Err(missing);
            }
            json!({"deleted":true})
        }
        Action::Acquire {
            work_session,
            site_id,
            id,
            offset,
        } => {
            if site_id.is_empty() || offset < 0 {
                return Err(missing);
            }
            static READS: std::sync::LazyLock<artifacts::WholeReads> =
                std::sync::LazyLock::new(Default::default);
            let _place = READS.enter(&member).ok_or(StatusCode::TOO_MANY_REQUESTS)?;
            let operation = ArtifactOp::Read {
                id,
                options: ReadOptions {
                    offset: Some(offset),
                    limit: Some(FILE_CHUNK),
                    defer_delivery: false,
                },
            };
            let Ok(Some(ArtifactAnswer::Read(ReadOutcome::Data {
                bytes,
                metadata,
                range_start,
                ..
            }))) = vault.serve_work::<evidence::VaultEnv>(
                None,
                &member,
                &site_id,
                &work_session,
                operation,
            )
            else {
                return Err(missing);
            };
            use base64::Engine;
            json!({"artifact":artifacts::owner_item(&metadata),"offset":range_start.unwrap_or(0),"base64":base64::engine::general_purpose::STANDARD.encode(bytes)})
        }
        Action::Retain {
            work_session,
            site_id,
            id,
        } => {
            let row = works
                .open_of(&member)
                .map_err(|_| failed)?
                .into_iter()
                .find(|r| r.id == work_session)
                .ok_or(missing)?;
            let scope = reach_lease::work::Scope::from(&row);
            let op = ArtifactOp::Retain { id };
            let reply = if let Some((service, target)) = desktop.as_ref().and_then(|d| {
                d.targets
                    .resolve(&member, &site_id)
                    .filter(|t| t.id == site_id)
                    .map(|t| (d, t))
            }) {
                service
                    .manager
                    .artifact(&member, &target.bind(Some(&scope)), op)
            } else {
                workers.artifact(&member, &work_session, &site_id, op).await
            };
            if !works.current(&scope) {
                return Err(StatusCode::CONFLICT);
            }
            let Some(ArtifactAnswer::Reply(answer)) = reply else {
                return Err(missing);
            };
            json!({"status":answer.status})
        }
    };
    if auth.identify(&headers).as_deref() != Some(member.as_str()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok::<_, StatusCode>(([("cache-control", "no-store")], Json(value)))
}

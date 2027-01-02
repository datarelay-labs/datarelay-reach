//! Which tenants the signed-in DP account sees, and which one a name means. A person says a tenant's name; every other operation
//! takes its ID. The DP is asked for each answer and nothing is kept: no answer comes from another person, another Work, an
//! earlier sign-in or a file, and a name this account does not see is told as not found, whether or not somebody else has it.
//! Looking up binds nothing. A Work gets its tenant from `work.tenant.verify` or its first read, and keeps that one.
use super::{valid_id, valid_revision, valid_selected_tenant};
use serde_json::{json, Value};

pub(crate) const OPERATION: &str = "internal.work.tenant.roster";
const PAGE: u64 = 100;
const NAME: &str = "the tenant's name as the DP shows it, 1 to 256 characters";

/// What was asked, when it is one of the questions that name no tenant ID.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Ask {
    List {
        offset: u64,
        limit: u64,
    },
    Lookup(String),
    Current,
    /// The check of `work.tenant.verify`, for the tenant of this name.
    Verify(String),
}

fn fault(reason: &str, expected: &str, required: &[&str], optional: &[&str]) -> Value {
    json!({"status":"INVALID_INPUT","data":{"effect":"none","reason":reason,"expected":expected,
        "accepted_parameters":[{"required":required,"optional":optional}]}})
}
fn name(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|name| {
            (1..=256).contains(&name.encode_utf16().count())
                && !name.trim().is_empty()
                && !name.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

/// `None` when the operation is another one, or `work.tenant.verify` with an ID.
pub(crate) fn ask(args: &Value) -> Option<Result<Ask, Value>> {
    let operation = args["operation_id"].as_str()?;
    let empty = serde_json::Map::new();
    let p = args["parameters"].as_object().unwrap_or(&empty);
    let extra = |known: &[&str]| p.keys().find(|key| !known.contains(&key.as_str())).cloned();
    Some(match operation {
        "work.tenant.list" => {
            let refused = |reason: &str| {
                fault(
                    reason,
                    "offset from 0 (go on with next_offset) and limit from 1 to 100",
                    &[],
                    &["offset", "limit"],
                )
            };
            if let Some(key) = extra(&["offset", "limit"]) {
                return Some(Err(refused(&format!("unexpected:parameters.{key}"))));
            }
            let whole = |key: &str, default: u64| {
                p.get(key)
                    .map_or(Some(default), Value::as_u64)
                    .filter(|n| *n <= 1_000_000)
            };
            match (whole("offset", 0), whole("limit", PAGE)) {
                (None, _) => Err(refused("invalid:parameters.offset")),
                (_, Some(limit @ 1..=PAGE)) => Ok(Ask::List {
                    offset: whole("offset", 0).unwrap_or(0),
                    limit,
                }),
                _ => Err(refused("invalid:parameters.limit")),
            }
        }
        "work.tenant.lookup" => {
            let refused = |reason: &str| fault(reason, NAME, &["name"], &[]);
            match (extra(&["name"]), p.get("name")) {
                (Some(key), _) => Err(refused(&format!("unexpected:parameters.{key}"))),
                (_, None) => Err(refused("missing:parameters.name")),
                (_, Some(value)) => name(value)
                    .map(Ask::Lookup)
                    .ok_or_else(|| refused("invalid:parameters.name")),
            }
        }
        "work.tenant.current" => match extra(&[]) {
            Some(key) => Err(fault(
                &format!("unexpected:parameters.{key}"),
                "no parameters",
                &[],
                &[],
            )),
            None => Ok(Ask::Current),
        },
        "work.tenant.verify" if p.contains_key("tenant_name") => {
            let refused = |reason: &str| {
                fault(
                    reason,
                    "either selected_tenant_id or tenant_name",
                    &["tenant_name"],
                    &[],
                )
            };
            match extra(&["tenant_name"]) {
                Some(key) => Err(refused(&format!("unexpected:parameters.{key}"))),
                None => name(&p["tenant_name"])
                    .map(Ask::Verify)
                    .ok_or_else(|| refused("invalid:parameters.tenant_name")),
            }
        }
        _ => return None,
    })
}

/// The question for the worker. `Current` needs the ID the Work has.
pub(crate) fn input(ask: &Ask, bound: Option<&str>) -> Option<Value> {
    let parameters = match ask {
        Ask::List { offset, limit } => json!({"view":"list","offset":offset,"limit":limit}),
        Ask::Lookup(name) | Ask::Verify(name) => json!({"view":"lookup","name":name}),
        Ask::Current => json!({"view":"id","tenant_id":bound?}),
    };
    Some(json!({"operation":OPERATION,"parameters":parameters}))
}

fn tenants(value: &Value, most: u64) -> bool {
    value.as_array().is_some_and(|rows| {
        rows.len() as u64 <= most
            && rows.iter().all(|row| {
                row.as_object().is_some_and(|o| o.len() == 2)
                    && row["tenant_id"].as_str().is_some_and(valid_id)
                    && name(&row["name"]).is_some()
            })
    })
}

/// Whether what came back answers what was asked, and nothing else.
fn sound(ask: &Ask, bound: Option<&str>, d: &Value) -> bool {
    let rows = |key: &str| d[key].as_array().map_or(0, Vec::len);
    matches!(d["role"].as_str(), Some("root" | "partner" | "tenant"))
        && d["source"] == "native_roster"
        && d["observed_at"].is_u64()
        && d["total"].is_u64()
        && d["revision"].as_str().is_some_and(valid_revision)
        && match ask {
            Ask::List { offset, limit } => {
                tenants(&d["tenants"], *limit)
                    && d["offset"] == *offset
                    && (d["next_offset"].is_null()
                        || d["next_offset"] == offset + rows("tenants") as u64)
            }
            Ask::Current => {
                tenants(&d["tenants"], 1)
                    && (rows("tenants") == 0 || d["tenants"][0]["tenant_id"].as_str() == bound)
            }
            Ask::Lookup(_) | Ask::Verify(_) => {
                tenants(&d["tenants"], PAGE)
                    && match d["match"].as_str() {
                        Some("MATCHED") => rows("tenants") == 1,
                        Some("AMBIGUOUS") => rows("tenants") > 1,
                        Some("NOT_FOUND") => rows("tenants") == 0 && tenants(&d["near"], 5),
                        _ => false,
                    }
            }
        }
}

const VERIFY: &str =
    "work.tenant.verify with selected_tenant_id, then the Case and Alert operations";

/// The answer in the words of the public operation. `bound` is the tenant this Work has already.
pub(crate) fn answer(ask: &Ask, bound: Option<&str>, data: &Value) -> Value {
    if !sound(ask, bound, data) {
        return json!({"status":"UPSTREAM_ERROR"});
    }
    let mut out = json!({"dp_account_role":data["role"],"observed_at":data["observed_at"],"source":"dp_roster_of_this_account",
        "completeness":"as_the_dp_answered_at_observed_at"});
    if let Some(bound) = bound {
        out["work_tenant_id"] = json!(bound);
    }
    let selectable = |row: &Value| row["tenant_id"].as_str().is_some_and(valid_selected_tenant);
    match ask {
        Ask::List { .. } => {
            for key in ["tenants", "total", "offset", "next_offset", "revision"] {
                out[key] = data[key].clone();
            }
            out["next"] = json!(VERIFY);
        }
        Ask::Current => match data["tenants"].get(0) {
            Some(row) => {
                out["selected_tenant_id"] = row["tenant_id"].clone();
                out["name"] = row["name"].clone();
                out["bound"] = json!(true);
            }
            None => return refused(
                "FORBIDDEN",
                "tenant_no_longer_available_to_this_dp_account",
                "ask the person to check the DP account, or open another Work for another tenant",
            ),
        },
        Ask::Lookup(asked) | Ask::Verify(asked) => {
            out["match"] = data["match"].clone();
            match data["match"].as_str() {
                // The only one that differs in case or spaces is most likely meant, and still it is not the name that was given: a
                // Work is bound to a tenant for good, so the name as the DP writes it, or its ID, has to be said.
                Some("MATCHED")
                    if selectable(&data["tenants"][0])
                        && data["tenants"][0]["name"].as_str().map(str::trim)
                            != Some(asked.trim()) =>
                {
                    out["match"] = json!("NOT_EXACT");
                    out["candidates"] = data["tenants"].clone();
                    out["next"] = json!(
                        "if this is the tenant that is meant, say its name as it is written here"
                    );
                }
                Some("MATCHED") if selectable(&data["tenants"][0]) => {
                    out["tenant"] = data["tenants"][0].clone();
                    out["next"] = json!(match bound {
                        Some(id) if data["tenants"][0]["tenant_id"].as_str() != Some(id) =>
                            "this Work keeps its tenant: open another Work, then work.tenant.verify there",
                        _ => VERIFY,
                    });
                }
                Some("AMBIGUOUS") => {
                    out["candidates"] = data["tenants"].clone();
                    out["next"] = json!("ask the person which tenant_id is meant; none was chosen");
                }
                _ => {
                    out["match"] = json!("NOT_FOUND");
                    out["near"] = data.get("near").cloned().unwrap_or(json!([]));
                    out["next"] = json!("check the name with the person; this DP account sees no tenant of that name");
                }
            }
        }
    }
    json!({"status":"OK","data":out})
}

pub(crate) fn refused(status: &str, reason: &str, next: &str) -> Value {
    json!({"status":status,"data":{"effect":"none","reason":reason,"next":next}})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(operation: &str, parameters: Value) -> Value {
        json!({"site_id":"s","page_id":"p","operation_id":operation,"parameters":parameters})
    }
    fn found(kind: &str, rows: Value) -> Value {
        json!({"role":"root","source":"native_roster","observed_at":1,"total":2,"revision":"a".repeat(64),
            "match":kind,"tenants":rows,"near":[]})
    }

    #[test]
    fn questions_without_an_id_are_told_from_all_others() {
        assert_eq!(ask(&call("soc.case.list", json!({}))), None);
        assert_eq!(
            ask(&call(
                "work.tenant.verify",
                json!({"selected_tenant_id":"t"})
            )),
            None
        );
        assert_eq!(
            ask(&call("work.tenant.list", json!({}))),
            Some(Ok(Ask::List {
                offset: 0,
                limit: 100
            }))
        );
        assert_eq!(
            ask(&call("work.tenant.lookup", json!({"name":"North Lab"}))),
            Some(Ok(Ask::Lookup("North Lab".into())))
        );
        assert_eq!(
            ask(&call("work.tenant.current", json!({}))),
            Some(Ok(Ask::Current))
        );
        for (operation, parameters, reason) in [
            (
                "work.tenant.list",
                json!({"limit":101}),
                "invalid:parameters.limit",
            ),
            (
                "work.tenant.list",
                json!({"offset":-1}),
                "invalid:parameters.offset",
            ),
            (
                "work.tenant.list",
                json!({"selected_tenant_id":"t"}),
                "unexpected:parameters.selected_tenant_id",
            ),
            ("work.tenant.lookup", json!({}), "missing:parameters.name"),
            (
                "work.tenant.lookup",
                json!({"name":" "}),
                "invalid:parameters.name",
            ),
            (
                "work.tenant.lookup",
                json!({"name":"a\nb"}),
                "invalid:parameters.name",
            ),
            (
                "work.tenant.current",
                json!({"x":1}),
                "unexpected:parameters.x",
            ),
            (
                "work.tenant.verify",
                json!({"tenant_name":"a","selected_tenant_id":"t"}),
                "unexpected:parameters.selected_tenant_id",
            ),
        ] {
            let Some(Err(fault)) = ask(&call(operation, parameters)) else {
                panic!("{operation} was taken")
            };
            assert_eq!(fault["data"]["reason"], reason);
            assert_eq!(fault["data"]["effect"], "none");
        }
    }

    #[test]
    fn one_match_is_given_several_are_never_chosen_from_and_none_says_nothing_of_others() {
        let ask = Ask::Lookup("Lab".into());
        // Another spelling is shown and not taken: neither a lookup nor a check goes on with it by itself.
        for near in [Ask::Lookup("LAB".into()), Ask::Verify("lab".into())] {
            let shown = answer(
                &near,
                None,
                &found("MATCHED", json!([{"tenant_id":"t","name":"Lab"}])),
            );
            assert_eq!(shown["data"]["match"], "NOT_EXACT");
            assert!(shown["data"].get("tenant").is_none());
            assert_eq!(shown["data"]["candidates"][0]["name"], "Lab");
        }
        let one = answer(
            &ask,
            None,
            &found("MATCHED", json!([{"tenant_id":"t","name":"Lab"}])),
        );
        assert_eq!(one["data"]["tenant"], json!({"tenant_id":"t","name":"Lab"}));
        let several = answer(
            &ask,
            None,
            &found(
                "AMBIGUOUS",
                json!([{"tenant_id":"t","name":"Lab"},{"tenant_id":"u","name":"LAB"}]),
            ),
        );
        assert!(several["data"].get("tenant").is_none());
        assert_eq!(several["data"]["candidates"].as_array().unwrap().len(), 2);
        let none = answer(&ask, None, &found("NOT_FOUND", json!([])));
        assert_eq!(none["data"]["match"], "NOT_FOUND");
        assert!(!none.to_string().contains("exist"));
        // The list's own row for all tenants is nothing a Work can have.
        let all = answer(
            &ask,
            None,
            &found("MATCHED", json!([{"tenant_id":"all-tenants","name":"Lab"}])),
        );
        assert_eq!(all["data"]["match"], "NOT_FOUND");
        // A Work that has a tenant is told so where the name means another.
        let other = answer(
            &ask,
            Some("u"),
            &found("MATCHED", json!([{"tenant_id":"t","name":"Lab"}])),
        );
        assert!(other["data"]["next"]
            .as_str()
            .unwrap()
            .contains("open another Work"));
    }

    #[test]
    fn an_answer_to_something_else_is_none() {
        let ask = Ask::Current;
        let row = json!([{"tenant_id":"other","name":"Lab"}]);
        assert_eq!(
            answer(&ask, Some("t"), &found("MATCHED", row))["status"],
            "UPSTREAM_ERROR"
        );
        assert_eq!(
            answer(&ask, Some("t"), &found("MATCHED", json!([])))["status"],
            "FORBIDDEN"
        );
        assert!(input(&ask, None).is_none());
        let mut broken = found("MATCHED", json!([{"tenant_id":"t","name":"Lab"}]));
        broken["revision"] = json!("x");
        assert_eq!(
            answer(&Ask::Lookup("lab".into()), None, &broken)["status"],
            "UPSTREAM_ERROR"
        );
    }
}

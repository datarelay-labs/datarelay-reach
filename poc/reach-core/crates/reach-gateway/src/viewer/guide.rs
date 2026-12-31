//! Whose work a viewer shows, in the words the person knows it by, and what else of theirs can be looked at now.
use futures_util::future::BoxFuture;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock, Weak};

/// The AI connection and the Work, by the same names every page of Reach uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    pub client: String,
    pub work: String,
    /// Tells two Works of one name apart. It names the Work to nobody else and opens nothing.
    pub key: String,
}

/// A session of the person that a viewer can show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenView {
    pub href: String,
    pub shown: Shown,
    pub app: String,
    /// Which application it is; two can have the same name.
    pub app_key: String,
}

pub trait WorkGuide: Send + Sync {
    fn work(&self, member: &str, work: &str) -> Option<Shown>;
    /// The member's own, and nobody else's.
    fn open<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Vec<OpenView>>;
}

/// Set once the Core knows its connections. Without it a viewer names no one.
#[derive(Clone, Default)]
pub struct Guide(Arc<OnceLock<Weak<dyn WorkGuide>>>);

impl Guide {
    pub fn set(&self, guide: &Arc<dyn WorkGuide>) {
        let _ = self.0.set(Arc::downgrade(guide));
    }

    fn get(&self) -> Option<Arc<dyn WorkGuide>> {
        self.0.get()?.upgrade()
    }

    /// Adds the names to what the page is told. They are for reading: nothing is decided by them.
    pub(crate) fn name(
        &self,
        state: &mut Value,
        member: &str,
        work: &str,
        app: Option<(&str, &str)>,
    ) {
        if let Some(shown) = self.get().and_then(|guide| guide.work(member, work)) {
            state["client"] = json!(shown.client);
            state["work"] = json!(shown.work);
            state["work_key"] = json!(shown.key);
        }
        if let Some((key, name)) = app {
            state["app"] = json!({"key": key, "name": name});
        }
    }

    pub(crate) async fn views(&self, member: &str) -> Value {
        let open = match self.get() {
            Some(guide) => guide.open(member).await,
            None => Vec::new(),
        };
        json!({"views": open.into_iter().map(|view| json!({"href": view.href, "client": view.shown.client,
            "work": view.shown.work, "key": view.shown.key, "app": view.app, "app_key": view.app_key})).collect::<Vec<_>>()})
    }
}

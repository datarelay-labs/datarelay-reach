//! The Core's side of the person's native view: what the viewer asks of a desktop, as the desktop's own operations
//! (the picture, the person's input as the controller of the epoch the viewer saw, and control moving to and from
//! the person).
use super::control::{Actor, Controller, Input, Rejection};
use super::drive::{Delivery, View};
use super::*;
use reach_gateway::desktop_viewer::{self as viewer, Backend, Frame, Standing};
use tokio_util::sync::CancellationToken;

struct Taking(Arc<Entry>);
impl Drop for Taking {
    fn drop(&mut self) {
        self.0.taking.store(false, Ordering::SeqCst);
    }
}

pub(super) struct ViewBackend {
    targets: Arc<Targets>,
    manager: Arc<Manager>,
}

impl ViewBackend {
    pub(super) fn new(targets: Arc<Targets>, manager: Arc<Manager>) -> Self {
        Self { targets, manager }
    }

    fn active(
        &self,
        member: &str,
        row: &Arc<Row>,
        target: &desktop_login::Target,
    ) -> Option<(Arc<Entry>, Arc<Live>)> {
        // Use these exact handles through dispatch, even if a replacement opens in between.
        self.manager
            .active(member, row)
            .filter(|(entry, _)| Some(entry.id) == target.session)
    }

    fn row(&self, member: &str, target: &desktop_login::Target) -> Option<Arc<Row>> {
        self.targets.ticket_row(member, &target.id)
    }
}

fn shown(controller: Controller) -> viewer::Controller {
    viewer::Controller {
        owner: controller.owner.name(),
        epoch: controller.epoch,
    }
}

fn word(delivery: Delivery) -> &'static str {
    match delivery {
        Delivery::Delivered => "OK",
        Delivery::Unknown | Delivery::Partial(_) => "UNKNOWN",
        Delivery::Rejected(Rejection::Busy) => "SESSION_BUSY",
        Delivery::Rejected(Rejection::NotReady) => "NOT_READY",
        Delivery::Rejected(Rejection::NotController) => "NOT_CONTROLLER",
        Delivery::Rejected(Rejection::OutOfBounds) => "OUT_OF_BOUNDS",
        Delivery::Rejected(reason) => reason.name(),
    }
}

impl Backend for ViewBackend {
    fn enabled(&self) -> bool {
        self.manager.enabled()
    }
    fn target(&self, member: &str, id: &str) -> Option<desktop_login::Target> {
        let row = self.targets.ticket_row(member, id)?;
        let (entry, _) = self.manager.active(member, &row)?;
        Some(row.target(entry.id))
    }

    fn standing(&self, member: &str, target: &desktop_login::Target) -> Standing {
        if !self.manager.enabled() {
            return Standing::Ended("turned_off");
        }
        match self.row(member, target) {
            Some(row) => self.manager.standing(target.session, member, &row),
            // The Work it belonged to is over, or the desktop is not the member's any more.
            None if self.targets.key_row(member, &target.id).is_some() => Standing::Ended("access"),
            None => Standing::Ended("work_ended"),
        }
    }

    fn take<'a>(
        &'a self,
        withdraw: CancellationToken,
        member: &'a str,
        target: &'a desktop_login::Target,
    ) -> BoxFuture<'a, Result<viewer::Controller, &'static str>> {
        Box::pin(async move {
            let row = self.row(member, target).ok_or("TARGET_UNAVAILABLE")?;
            let active = self.active(member, &row, target).ok_or("NOT_READY")?;
            let entry = &active.0;
            if entry.taking.swap(true, Ordering::SeqCst) {
                return Err("BUSY");
            }
            let _taking = Taking(entry.clone());
            if let Some(input) = &entry.session().ai_input {
                input.stop_and_wait();
            }
            let until = tokio::time::Instant::now() + Duration::from_secs(60);
            while entry.asked.load(Ordering::SeqCst) > 0 {
                tokio::select! {
                    _=withdraw.cancelled()=>return Err("WITHDRAWN"),
                    _=tokio::time::sleep_until(until)=>return Err("BUSY"),
                    _=tokio::time::sleep(Duration::from_millis(20))=>{}
                }
            }
            if !self.targets.allows(member, &row) {
                return Err("TARGET_UNAVAILABLE");
            }
            self.manager
                .transfer_on(member, &row, active, Actor::Human, Some(withdraw))
                .await
                .map(shown)
        })
    }

    fn give_back<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
    ) -> BoxFuture<'a, Result<viewer::Controller, &'static str>> {
        Box::pin(async move {
            let row = self.row(member, target).ok_or("TARGET_UNAVAILABLE")?;
            self.manager
                .transfer_on(
                    member,
                    &row,
                    self.active(member, &row, target).ok_or("NOT_READY")?,
                    Actor::Ai,
                    None,
                )
                .await
                .map(shown)
        })
    }

    fn frame<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
        since: Option<u64>,
        used: bool,
    ) -> BoxFuture<'a, Frame> {
        Box::pin(async move {
            let Some(row) = self.row(member, target) else {
                return Frame::Failed("TARGET_UNAVAILABLE");
            };
            let Some(active) = self.active(member, &row, target) else {
                return Frame::Failed("NOT_READY");
            };
            match self.manager.view(active, since, used).await {
                View::NotModified => Frame::NotModified,
                View::Failed(code) => Frame::Failed(code),
                View::Frame(picture) => Frame::Picture(viewer::Picture {
                    png: picture.png,
                    width: picture.width,
                    height: picture.height,
                    revision: picture.revision,
                    controller: picture.controller.map(shown),
                }),
            }
        })
    }

    fn input<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
        epoch: u64,
        input: &'a Value,
    ) -> BoxFuture<'a, &'static str> {
        Box::pin(async move {
            let Some(row) = self.row(member, target) else {
                return "NOT_READY";
            };
            let Some(input) = Input::from_json(input) else {
                return "INVALID_INPUT";
            };
            let Some(active) = self.active(member, &row, target) else {
                return "NOT_READY";
            };
            word(
                self.manager
                    .input_on(active, Actor::Human, epoch, input)
                    .await,
            )
        })
    }
}

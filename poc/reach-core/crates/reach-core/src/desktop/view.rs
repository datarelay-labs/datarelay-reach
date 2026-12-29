//! The Core's side of the person's native view: what the viewer asks of a desktop, as the desktop's own operations
//! (the picture, the person's input as the controller of the epoch the viewer saw, and control moving to and from
//! the person).
use super::control::{Actor, Controller, Input, Rejection};
use super::drive::{Delivery, View};
use super::*;
use reach_gateway::desktop_viewer::{self as viewer, Backend, Frame, Standing};

pub(super) struct ViewBackend {
    targets: Arc<Targets>,
    manager: Arc<Manager>,
}

impl ViewBackend {
    pub(super) fn new(targets: Arc<Targets>, manager: Arc<Manager>) -> Self {
        Self { targets, manager }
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
        Delivery::Rejected(Rejection::Unsupported) => "UNSUPPORTED",
    }
}

impl Backend for ViewBackend {
    fn target(&self, member: &str, id: &str) -> Option<desktop_login::Target> {
        let row = self.targets.ticket_row(member, id)?;
        (self.manager.state(member, &row).0 == "active").then(|| row.target())
    }

    fn standing(&self, member: &str, target: &desktop_login::Target) -> Standing {
        match self.row(member, target) {
            Some(row) => self.manager.standing(member, &row),
            // The Work it belonged to is over, or the desktop is not the member's any more.
            None if self.targets.key_row(member, &target.id).is_some() => Standing::Ended("access"),
            None => Standing::Ended("work_ended"),
        }
    }

    fn take<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
    ) -> BoxFuture<'a, Result<viewer::Controller, &'static str>> {
        Box::pin(async move {
            let row = self.row(member, target).ok_or("TARGET_UNAVAILABLE")?;
            self.manager
                .transfer(member, &row, Actor::Human)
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
                .transfer(member, &row, Actor::Ai)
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
            match self.manager.view(member, &row, since, used).await {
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
            word(
                self.manager
                    .input(member, &row, Actor::Human, epoch, input)
                    .await,
            )
        })
    }
}

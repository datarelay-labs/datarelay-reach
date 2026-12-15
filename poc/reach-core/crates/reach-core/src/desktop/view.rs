//! The Core's side of the person's native view: what the viewer asks of a desktop, as the desktop's own operations
//! (the picture, the person's input as the controller of the epoch the viewer saw, and control moving to and from
//! the person).
use super::control::{Actor, Controller, Input, Rejection};
use super::drive::{Delivery, View};
use super::*;
use reach_gateway::desktop_viewer::{self as viewer, Backend, Frame};

pub(super) struct ViewBackend {
    targets: Arc<Targets>,
    manager: Arc<Manager>,
}

impl ViewBackend {
    pub(super) fn new(targets: Arc<Targets>, manager: Arc<Manager>) -> Self {
        Self { targets, manager }
    }

    fn row(&self, member: &str, target: &desktop_login::Target) -> Option<Arc<Row>> {
        self.targets
            .for_member(member)
            .iter()
            .find(|row| row.id == target.id)
            .cloned()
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
        Delivery::Unknown => "UNKNOWN",
        Delivery::Rejected(Rejection::NotReady) => "NOT_READY",
        Delivery::Rejected(Rejection::NotController) => "NOT_CONTROLLER",
        Delivery::Rejected(Rejection::OutOfBounds) => "OUT_OF_BOUNDS",
        Delivery::Rejected(Rejection::Unsupported) => "UNSUPPORTED",
    }
}

impl Backend for ViewBackend {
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
    ) -> BoxFuture<'a, Frame> {
        Box::pin(async move {
            let Some(row) = self.row(member, target) else {
                return Frame::Failed("TARGET_UNAVAILABLE");
            };
            match self.manager.view(member, &row, since).await {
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

use reach_core::{run, Config};
use std::{io, path::Path, process::ExitCode};
use tokio::signal::unix::{signal, SignalKind};

async fn serve() -> io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let config = match (arguments.next(), arguments.next()) {
        (Some(path), None) => Config::load(Path::new(&path))?,
        (None, None) => Config::from_environment()?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: reach-core [config.toml|config.json]",
            ))
        }
    };
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    run(
        config,
        async move {
            tokio::select! {
                _ = term.recv() => (),
                _ = interrupt.recv() => (),
            }
        },
        |addr| println!("Reach Core listening on {addr}"),
    )
    .await
}

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Reach Core startup or shutdown failed");
            ExitCode::FAILURE
        }
    }
}

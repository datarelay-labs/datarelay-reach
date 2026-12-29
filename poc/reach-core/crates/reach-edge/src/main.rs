use reach_edge::{
    service::{ask, Edge, Refused},
    Machine,
};
use serde_json::{json, Value};
use std::{io, path::Path, process::ExitCode, sync::Arc, time::Duration};

const USAGE: &str =
    "usage: reach-edge serve CONFIG | status CONFIG | restore CONFIG (goes back while a new address is on trial)";

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let words: Vec<_> = arguments.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["serve", config] => serve(config),
        ["status", config] => question(config, "state"),
        ["restore", config] => question(config, "restore"),
        _ => Err(io::Error::other(USAGE)),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(config: &str) -> io::Result<()> {
    let edge = Arc::new(Edge::open(Machine::load(Path::new(config))?)?);
    edge.settle();
    edge.clone().watch();
    edge.listen()
}

fn question(config: &str, op: &str) -> io::Result<()> {
    let machine = Machine::load(Path::new(config))?;
    let answer: Result<Value, Refused> =
        ask(&machine.socket, op, json!({}), Duration::from_secs(30))?;
    match answer {
        Ok(value) => {
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
        Err(Refused(text)) => Err(io::Error::other(text)),
    }
}

//! Which Node.js the browser workers may run on. The least version of every supported line is in one file for the Core, the
//! worker, the release tools and CI (`poc/worker-host/node_floor.json`).
use crate::config::invalid;
use std::{
    collections::BTreeMap,
    io,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const FLOORS: &str = include_str!("../../../../worker-host/node_floor.json");
const PATIENCE: Duration = Duration::from_secs(10);

fn parts(version: &str) -> Option<[u32; 3]> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let numbers: Vec<u32> = version
        .split('.')
        .map(|part| {
            part.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    numbers.try_into().ok()
}

/// Why this version is not used, for the operator.
fn problem(version: &str) -> Option<String> {
    let mut floors: BTreeMap<String, String> = serde_json::from_str(FLOORS).unwrap_or_default();
    floors.remove("comment");
    let supported = floors.values().cloned().collect::<Vec<_>>().join(", ");
    let Some(found) = parts(version) else {
        return Some(format!(
            "it says it is {version:?}, which is no release of Node.js. Reach needs one of these or a later one of the same line: {supported}"
        ));
    };
    let Some(floor) = floors.get(&found[0].to_string()) else {
        return Some(format!("Node.js {version} is of a line Reach does not support. It needs one of these or a later one of the same line: {supported}"));
    };
    (parts(floor)? > found).then(|| {
        format!("Node.js {version} lacks security fixes. Reach needs {floor} or later of this line")
    })
}

/// Asks the program that is configured. What it answers is told with its path, so that the right one gets replaced.
pub(crate) fn check(node: &Path) -> io::Result<()> {
    let refused = |why: &str| Err(invalid(format!("{}: {why}", node.display())));
    let started = Instant::now();
    let mut child = loop {
        match Command::new(node)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            // Somebody is still writing it, an update for example.
            Err(error)
                if error.kind() == io::ErrorKind::ExecutableFileBusy
                    && started.elapsed() < PATIENCE =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            other => break other?,
        }
    };
    while child.try_wait()?.is_none() {
        if started.elapsed() > PATIENCE {
            let _ = child.kill();
            let _ = child.wait();
            return refused("it did not say its version in time");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    let said = String::from_utf8_lossy(&output.stdout);
    let said: String = said.trim().chars().take(40).collect();
    match problem(&said) {
        Some(why) => refused(&why),
        None if output.status.success() => Ok(()),
        None => refused("it does not run"),
    }
}

#[cfg(test)]
pub(crate) fn stand_in(directory: &Path, version: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join("node");
    std::fs::write(&path, format!("#!/bin/sh\necho {version}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_below_the_security_floor_or_of_an_unknown_line_is_refused_by_name() {
        let root = tempfile::tempdir().unwrap();
        let ask = |version: &str| check(&stand_in(root.path(), version)).map_err(|e| e.to_string());
        for good in ["v24.24.0", "v24.25.3", "v22.24.0", "v26.15.1", "v26.16.0"] {
            assert_eq!(ask(good), Ok(()), "{good}");
        }
        for (bad, why) in [
            ("v24.23.9", "24.24.0 or later"),
            ("v24.21.0", "24.24.0 or later"),
            ("v22.23.1", "22.24.0 or later"),
            ("v26.15.0", "26.15.1 or later"),
            ("v20.19.0", "does not support"),
            ("v25.9.0", "does not support"),
            ("v24.24.0-nightly", "no release"),
            ("", "no release"),
        ] {
            let said = ask(bad).unwrap_err();
            assert!(said.contains(why), "{bad}: {said}");
            assert!(said.contains(root.path().to_str().unwrap()), "{said}");
        }
        assert!(check(Path::new("/bin/false")).is_err());
        assert!(check(&root.path().join("missing")).is_err());
    }
}

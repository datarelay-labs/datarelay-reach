use reach_core::{
    backup_state, check_config, check_native_history, migrate_state, provision_native_history,
    restore_state, run, Config, Ended,
};
use std::{io, path::Path, process::ExitCode};
use tokio::signal::unix::{signal, SignalKind};

fn migrate(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    let [config, legacy, backup] = arguments else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core migrate-state CONFIG LEGACY_STATE_DIR NEW_BACKUP_DIR",
        ));
    };
    let config = Config::load(Path::new(config))?;
    let report = migrate_state(&config, Path::new(legacy), Path::new(backup))?;
    println!(
        "Adopted {} files ({} already identical); not Core state and left alone: {}",
        report.copied,
        report.identical,
        if report.ignored.is_empty() {
            "none".to_owned()
        } else {
            report.ignored.join(", ")
        }
    );
    match report.backup {
        Some(backup) => println!("Backup of the previous state: {}", backup.display()),
        None => println!("Nothing changed, so no backup was made"),
    }
    Ok(())
}

fn restore(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    let [config, backup] = arguments else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core restore-state CONFIG BACKUP_DIR",
        ));
    };
    restore_state(&Config::load(Path::new(config))?, Path::new(backup))?;
    println!("State restored from {}", Path::new(backup).display());
    Ok(())
}

fn backup(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    let [config, backup] = arguments else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core backup-state CONFIG NEW_BACKUP_DIR",
        ));
    };
    backup_state(&Config::load(Path::new(config))?, Path::new(backup))?;
    println!("State backed up to {}", Path::new(backup).display());
    Ok(())
}

fn provision(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    let [config, backup, confirm] = arguments else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core provision-native-history CONFIG NEW_BACKUP_DIR --first-use",
        ));
    };
    if confirm != "--first-use" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--first-use must state that this Core never had a native intent history",
        ));
    }
    provision_native_history(&Config::load(Path::new(config))?, Path::new(backup))?;
    println!(
        "Native intent history created and authenticated; previous state backed up to {}",
        Path::new(backup).display()
    );
    Ok(())
}

fn check(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    let [config] = arguments else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core check-config CONFIG",
        ));
    };
    let report = check_config(&Config::load(Path::new(config))?)?;
    println!(
        "Configuration OK: {} member(s); desktop targets: {}; owner channel: {}",
        report.members,
        if report.desktop_targets { "yes" } else { "no" },
        if report.owner_channel { "yes" } else { "no" }
    );
    Ok(())
}

/// Reads the password for an account: twice without showing it at a terminal, or one line of the input. Never an argument,
/// which every user of the machine could read.
fn read_password() -> io::Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    let input = io::stdin();
    if !input.is_terminal() {
        let mut line = String::new();
        input.lock().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    let ask = |prompt: &str| -> io::Result<String> {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let hidden = reach_core::HiddenInput::start()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        drop(hidden);
        eprintln!();
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    };
    let first = ask("Initial password: ")?;
    if ask("Again: ")? != first {
        return Err(io::Error::other("the two passwords differ"));
    }
    Ok(first)
}

fn account(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    use reach_core::AccountRequest as Request;
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core account list CONFIG | create CONFIG USERNAME TEAM [--server-admin] | grant-admin CONFIG USERNAME | reset-password CONFIG USERNAME | reset-mfa CONFIG USERNAME (the password is read from the terminal or the input; the Core must be stopped)",
        )
    };
    let words = arguments
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(usage)?;
    let (config, request) = match words.as_slice() {
        ["list", config] => (config, Request::List),
        ["create", config, id, team] => (
            config,
            Request::Create {
                id,
                team,
                admin: false,
            },
        ),
        ["create", config, id, team, "--server-admin"] => (
            config,
            Request::Create {
                id,
                team,
                admin: true,
            },
        ),
        ["grant-admin", config, id] => (config, Request::GrantAdmin { id }),
        ["reset-password", config, id] => (config, Request::Reset { id }),
        ["reset-mfa", config, id] => (config, Request::ResetMfa { id }),
        _ => return Err(usage()),
    };
    reach_core::account_command(&Config::load(Path::new(config))?, request, read_password)
}

async fn serve() -> io::Result<Ended> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|name| name == "account") {
        return account(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments.first().is_some_and(|x| x == "team") {
        let args = arguments
            .iter()
            .map(|s| {
                s.to_str()
                    .ok_or_else(|| io::Error::other("invalid team argument"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        return (match args.as_slice() {
            ["team", "list", "--config", path] => {
                reach_core::team_command(&Config::load(Path::new(path))?, None)
            }
            ["team", "bootstrap", "--config", path, "--team", team, "--member", id, flags @ ..]
                if flags.is_empty() || flags == ["--add-admin"] =>
            {
                reach_core::team_command(
                    &Config::load(Path::new(path))?,
                    Some((team, id, !flags.is_empty())),
                )
            }
            _ => Err(io::Error::other(
                "expected team list --config PATH or team bootstrap --config PATH --team ID --member ID [--add-admin]",
            )),
        })
        .map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "native-builds")
    {
        return native_builds(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "native-writes")
    {
        return native_writes(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "migrate-state")
    {
        return migrate(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "restore-state")
    {
        return restore(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments.first().is_some_and(|name| name == "recover") {
        use std::io::{IsTerminal, Read};
        let [_, config, file] = arguments.as_slice() else {
            return Err(io::Error::other(
                "usage: reach-core recover CONFIG FILE < PASSPHRASE_FILE",
            ));
        };
        if io::stdin().is_terminal() {
            return Err(io::Error::other(
                "supply the passphrase on a private input descriptor",
            ));
        }
        let mut pass = zeroize::Zeroizing::new(String::new());
        io::stdin()
            .take(515)
            .read_to_string(&mut pass)
            .map_err(|_| io::Error::other("cannot read passphrase"))?;
        if pass.len() >= 515 {
            return Err(io::Error::other("invalid passphrase length"));
        }
        return reach_core::recover(
            &Config::load(Path::new(config))?,
            Path::new(file),
            pass.trim_end_matches(['\r', '\n']),
        )
        .map(|()| Ended::Stopped);
    }
    if arguments.first().is_some_and(|name| name == "backup-state") {
        return backup(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments.first().is_some_and(|name| name == "check-config") {
        return check(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "provision-native-history")
    {
        return provision(&arguments[1..]).map(|()| Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "check-native-history")
    {
        let [config] = &arguments[1..] else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: reach-core check-native-history CONFIG",
            ));
        };
        check_native_history(&Config::load(Path::new(config))?)?;
        println!("Native intent history compatible and authenticated");
        return Ok(Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "security-level")
    {
        println!("{}", reach_core::SECURITY_LEVEL);
        return Ok(Ended::Stopped);
    }
    if arguments
        .first()
        .is_some_and(|name| name == "check-restrictions")
    {
        let [config] = &arguments[1..] else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: reach-core check-restrictions CONFIG",
            ));
        };
        reach_core::check_restrictions(&Config::load(Path::new(config))?)?;
        println!("Every restriction in the state is honoured");
        return Ok(Ended::Stopped);
    }
    let mut arguments = arguments.into_iter();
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
    reach_core::check_programs(&config)?;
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

/// The product builds this deployment adds or withdraws (REACH_OPERATIONS, "Product builds").
fn native_builds(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    use reach_core::NativeBuildsRequest as Request;
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core native-builds CONFIG list | candidate BUILD_SHA256 ORIGIN LABEL | approve BUILD_SHA256 ORIGIN [WORD]... | withdraw BUILD_SHA256 ORIGIN",
        )
    };
    let words = arguments
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(usage)?;
    let (config, request) = match words.as_slice() {
        [config, "list"] => (config, Request::List),
        [config, "candidate", build, origin, label] => (
            config,
            Request::Candidate {
                build,
                origin,
                label,
            },
        ),
        [config, "approve", build, origin, allow @ ..] => (
            config,
            Request::Approve {
                build,
                origin,
                allow: allow.to_vec(),
            },
        ),
        [config, "withdraw", build, origin] => (config, Request::Withdraw { build, origin }),
        _ => return Err(usage()),
    };
    reach_core::native_builds_command(&Config::load(Path::new(config))?, request)
}

/// The writes this deployment opens for one Work, and what became of every write (REACH_OPERATIONS, "Writes to a product").
fn native_writes(arguments: &[std::ffi::OsString]) -> io::Result<()> {
    use reach_core::NativeWritesRequest as Request;
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: reach-core native-writes CONFIG list | history [LAST] | open WORK SITE TENANT OPERATION OBJECT MINUTES [REQUESTS] | withdraw ID",
        )
    };
    let words = arguments
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(usage)?;
    let (config, request) = match words.as_slice() {
        [config, "list"] => (config, Request::List),
        [config, "history"] => (config, Request::History { last: 50 }),
        [config, "history", last] => (
            config,
            Request::History {
                last: last.parse().map_err(|_| usage())?,
            },
        ),
        [config, "open", work, site, tenant, operation, object, minutes, uses @ ..]
            if uses.len() <= 1 =>
        {
            (
                config,
                Request::Open {
                    work,
                    site,
                    tenant,
                    operation,
                    object,
                    minutes: minutes.parse().map_err(|_| usage())?,
                    uses: match uses {
                        [uses] => uses.parse().map_err(|_| usage())?,
                        _ => 1,
                    },
                },
            )
        }
        [config, "withdraw", id] => (config, Request::Withdraw { id }),
        _ => return Err(usage()),
    };
    reach_core::native_writes_command(&Config::load(Path::new(config))?, request)
}

#[tokio::main]
async fn main() -> ExitCode {
    match serve().await {
        Ok(Ended::Stopped) => ExitCode::SUCCESS,
        // systemd starts it again (`Restart=on-failure`), and the number says that nothing went wrong.
        Ok(Ended::Restart) => ExitCode::from(75),
        Err(error) => {
            // The migration command is run by the operator and its errors name what to fix; serving stays generic.
            if std::env::args_os().nth(1).is_some_and(|name| {
                name == "migrate-state"
                    || name == "native-builds"
                    || name == "native-writes"
                    || name == "team"
                    || name == "account"
                    || name == "restore-state"
                    || name == "recover"
                    || name == "backup-state"
                    || name == "check-config"
                    || name == "check-native-history"
                    || name == "check-restrictions"
                    || name == "security-level"
                    || name == "provision-native-history"
            }) {
                eprintln!("State command refused: {error}");
            } else {
                eprintln!("Reach Core startup or shutdown failed");
            }
            ExitCode::FAILURE
        }
    }
}

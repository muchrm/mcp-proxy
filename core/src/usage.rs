//! Local request metadata only. The writer never receives request or response bodies.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, params};
use serde::Deserialize;
use std::{
    env,
    io::Write,
    path::PathBuf,
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
    time::{Duration, Instant},
};

pub struct Usage {
    path: PathBuf,
    seconds: i64,
}

impl Usage {
    #[cfg(test)]
    pub(crate) fn at_test_path(path: PathBuf) -> Self {
        Self {
            path,
            seconds: 604800,
        }
    }
    pub fn from_env() -> Result<Self> {
        let days = match env::var("USAGE_LOG_RETENTION_DAYS") {
            Ok(s) => s
                .parse::<u32>()
                .context("invalid USAGE_LOG_RETENTION_DAYS")?,
            Err(env::VarError::NotPresent) => 7,
            Err(e) => return Err(e.into()),
        };
        ensure!(days > 0, "USAGE_LOG_RETENTION_DAYS must be positive");
        let path = env::var_os("USAGE_LOG_DB")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("usage.sqlite3"));
        Ok(Self {
            path,
            seconds: i64::from(days) * 86400,
        })
    }

    pub fn show(&self, args: impl Iterator<Item = String>) -> Result<()> {
        let filter = Filter::parse(args)?;
        let db = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .context("cannot open usage log. Start the proxy first")?;
        filter.print(&db, self.seconds, std::io::stdout().lock())
    }

    pub(crate) fn start(self) -> Result<Logger> {
        let db = Connection::open(self.path).context("cannot open usage log")?;
        init(&db, self.seconds)?;
        let (tx, rx) = mpsc::sync_channel::<Event>(512);
        std::thread::Builder::new()
            .name("usage".into())
            .spawn(move || {
                let interval = Duration::from_secs(300);
                let mut next = Instant::now() + interval;
                loop {
                    match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                        Ok(event) => {
                            if event.save(&db).is_err() {
                                eprintln!("usage log insert failed");
                            }
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => (),
                    }
                    if Instant::now() >= next {
                        if prune(&db, self.seconds).is_err() {
                            eprintln!("usage log cleanup failed");
                        }
                        next = Instant::now() + interval;
                    }
                }
            })?;
        Ok(Logger(tx))
    }
}

fn init(db: &Connection, seconds: i64) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS calls (
        ts INTEGER NOT NULL, actor TEXT NOT NULL, route TEXT NOT NULL,
        method TEXT NOT NULL, tool TEXT NOT NULL, status INTEGER NOT NULL, ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS calls_ts ON calls(ts);",
    )?;
    prune(db, seconds)
}
fn prune(db: &Connection, seconds: i64) -> rusqlite::Result<()> {
    db.execute("DELETE FROM calls WHERE ts < unixepoch() - ?1", [seconds])?;
    Ok(())
}

pub(crate) struct Logger(SyncSender<Event>);
impl Logger {
    pub fn record(&self, event: Event) {
        if self.0.try_send(event).is_err() {
            eprintln!("usage log queue unavailable, dropped event");
        }
    }
}

pub(crate) struct Event {
    pub ts: u64,
    pub route: String,
    pub meta: Metadata,
    pub status: u16,
    pub ms: u64,
}
impl Event {
    fn save(&self, db: &Connection) -> rusqlite::Result<()> {
        db.prepare_cached(
            "INSERT INTO calls (ts,actor,route,method,tool,status,ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
        )?
        .execute(params![
            self.ts,
            self.meta.actor,
            self.route,
            self.meta.method,
            self.meta.tool,
            self.status,
            self.ms
        ])?;
        Ok(())
    }
}

pub(crate) struct Metadata {
    pub actor: String,
    pub method: String,
    pub tool: String,
}
impl Default for Metadata {
    fn default() -> Self {
        Self {
            actor: "unknown".into(),
            method: "-".into(),
            tool: "-".into(),
        }
    }
}

#[derive(Deserialize)]
struct Rpc {
    method: String,
    params: Option<Params>,
}
#[derive(Deserialize)]
struct Params {
    name: Option<String>,
}
impl Metadata {
    pub fn rpc(&mut self, data: &[u8]) {
        let Ok(rpc) = serde_json::from_slice::<Rpc>(data) else {
            return;
        };
        match rpc.method.as_str() {
            "tools/call" => {
                if let Some(name) = rpc.params.and_then(|p| p.name)
                    && (1..=128).contains(&name.len())
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
                {
                    self.tool = name;
                }
            }
            "initialize"
            | "ping"
            | "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
            | "notifications/roots/list_changed"
            | "tools/list"
            | "resources/list"
            | "resources/read"
            | "resources/templates/list"
            | "resources/subscribe"
            | "resources/unsubscribe"
            | "prompts/list"
            | "prompts/get"
            | "logging/setLevel"
            | "completion/complete"
            | "tasks/get"
            | "tasks/result"
            | "tasks/list"
            | "tasks/cancel" => (),
            _ => return,
        }
        self.method = rpc.method;
    }
}

struct Filter {
    limit: u32,
    route: Option<String>,
    tool: Option<String>,
}
impl Filter {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut f = Self {
            limit: 30,
            route: None,
            tool: None,
        };
        while let Some(key) = args.next() {
            let val = args
                .next()
                .context("expected a value after --limit, --route or --tool")?;
            match key.as_str() {
                "--limit" => f.limit = val.parse()?,
                "--route" => f.route = Some(val),
                "--tool" => f.tool = Some(val),
                _ => anyhow::bail!("expected --limit, --route or --tool"),
            }
        }
        ensure!((1..=1000).contains(&f.limit), "limit must be 1 to 1000");
        Ok(f)
    }

    fn print(&self, db: &Connection, seconds: i64, mut out: impl Write) -> Result<()> {
        let mut stmt = db.prepare(
            "SELECT datetime(ts,'unixepoch'), actor,route,method,tool,status,ms
             FROM calls WHERE ts >= unixepoch() - ?1
             AND (?2 IS NULL OR route=?2) AND (?3 IS NULL OR tool=?3)
             ORDER BY ts DESC, rowid DESC LIMIT ?4",
        )?;
        let mut rows = stmt.query(params![seconds, self.route, self.tool, self.limit])?;
        writeln!(
            out,
            "UTC                  ACTOR  ROUTE  METHOD  TOOL  HTTP  MS"
        )?;
        while let Some(row) = rows.next()? {
            writeln!(
                out,
                "{}  {}  {}  {}  {}  {}  {}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, u16>(5)?,
                row.get::<_, u64>(6)?
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_metadata() {
        for body in [
            r#"{"method":"tools/call","params":{"name":"bad\nname"}}"#,
            r#"{"method":"tools/list","params":{"name":"secret"}}"#,
            r#"{"method":"secret","params":{"name":"secret"}}"#,
            "invalid",
        ] {
            let mut meta = Metadata::default();
            meta.rpc(body.as_bytes());
            assert_eq!(meta.tool, "-");
            assert!(!meta.method.contains("secret"));
        }
    }

    #[test]
    fn history_filters_and_retention() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let week = 7 * 86400;
        init(&db, week)?;
        let now = db.query_row("SELECT unixepoch()", [], |r| r.get::<_, u64>(0))?;
        for (age, route, tool) in [
            (8, "/expired", "old"),
            (2, "/orca", "list_bots"),
            (1, "/mt5", "quote"),
            (0, "/orca", "get_agent_status"),
        ] {
            let mut meta = Metadata {
                actor: "dev@example.org".into(),
                ..Default::default()
            };
            let data = serde_json::json!({"jsonrpc":"2.0","id":"private","method":"tools/call",
                "params":{"name":tool,"arguments":{"note":"private"}}});
            meta.rpc(&serde_json::to_vec(&data)?);
            Event {
                ts: now - age * 86400,
                route: route.into(),
                meta,
                status: 200,
                ms: 12,
            }
            .save(&db)?;
        }
        let show = |args: &str| -> Result<String> {
            let mut out = Vec::new();
            Filter::parse(args.split_whitespace().map(String::from))?.print(&db, week, &mut out)?;
            Ok(String::from_utf8(out)?)
        };
        assert_eq!(show("")?.lines().count(), 4);
        assert!(!show("")?.contains("private"));
        assert!(show("--limit 1")?.ends_with("get_agent_status  200  12\n"));
        assert!(
            show("--route /orca --tool list_bots")?
                .contains("dev@example.org  /orca  tools/call  list_bots")
        );
        assert_eq!(show("--route /mt5 --tool list_bots")?.lines().count(), 1);
        assert_eq!(show("--tool 'OR'1'='1")?.lines().count(), 1);
        assert!(show("--limit 0").is_err());
        assert!(show("--limit 1001").is_err());
        assert!(show("--route").is_err());
        init(&db, week)?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM calls", [], |r| r.get::<_, i64>(0))?,
            3
        );
        prune(&db, 3600)?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM calls", [], |r| r.get::<_, i64>(0))?,
            1
        );
        Ok(())
    }
}

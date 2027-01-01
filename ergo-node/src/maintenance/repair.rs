//! Presentation and offline locking for the repair command.
use super::*;
use ergo_state::maintenance::{apply_repair, inspect_repair, RepairReport};
use std::fmt::Write;

pub(super) fn run(
    dir: &Path,
    apply: bool,
    header: Option<&str>,
    json: bool,
    config: Option<&Path>,
) -> Result<(String, i32)> {
    let requested = header.map(parse_header_id_hex).transpose()?;
    let path = recovery_path(dir)?;
    let window = recovery_window(dir, config, apply)?;
    let mut report = {
        let db = ReadOnlyDatabase::open(&path)
            .map_err(|e| database_access_error("state.redb", e, cfg!(windows)))?;
        inspect_repair(&path, &db.begin_read()?, window)?
    };
    if let Some(id) = requested {
        let hex = hex::encode(id);
        if !report.heavier.iter().any(|f| f.root.id == hex) {
            return Err(fail("--header must name a heavier marked root"));
        }
    }
    let selection = report.select(requested);
    if let (true, Some(root)) = (apply, selection) {
        let db = open_recovery_database(&path)?;
        report = apply_repair(&path, &db, requested, root, window)?;
    }
    let status = if report.applied.is_none() && !report.heavier.is_empty() {
        2
    } else {
        0
    };
    let text = if json {
        serde_json::to_string_pretty(&report)?
    } else {
        human(&report, dir, selection, config)?
    };
    Ok((text, status))
}

fn human(
    report: &RepairReport,
    dir: &Path,
    selection: Option<[u8; 32]>,
    config: Option<&Path>,
) -> Result<String> {
    let mut text = format!(
        "Network {}  Backend {}\nApplied tip {}  {}\nBest header {}  {}  score {}\n",
        report.network,
        report.backend,
        report.applied_tip.height,
        report.applied_tip.id,
        report.best_header.height,
        report.best_header.id,
        report.best_header.score
    );
    if report.heavier.is_empty() {
        writeln!(text, "No heavier branch blocked by validation marks.")?;
    }
    for (label, findings) in [
        (
            "Heavier branch blocked by validation marks",
            &report.heavier,
        ),
        (
            "Weaker or equal-work branch (information only)",
            &report.weaker,
        ),
    ] {
        for f in findings {
            writeln!(text, "\n{label}")?;
            writeln!(text, "Rejected root {}  {}", f.root.height, f.root.id)?;
            match &f.provenance {
                Some(r) => writeln!(
                    text,
                    "rejected by binary {} under rules epoch {}: {}",
                    r.binary_version, r.rules_epoch, r.reason_code
                )?,
                None => writeln!(text, "Rejection provenance unknown")?,
            }
            writeln!(
                text,
                "Blocked tip {}  {}  score {}",
                f.blocked_tip.height, f.blocked_tip.id, f.blocked_tip.score
            )?;
            writeln!(
                text,
                "Affected {}  PoW excluded {}",
                f.affected, f.pow_excluded
            )?;
            if let Some(n) = f.missing_sections {
                writeln!(text, "Missing sections {n}")?
            }
            if let (Some(h), Some(n)) = (f.fork_height, f.rollback_depth) {
                writeln!(text, "Fork height {h}  Rollback {n} blocks")?
            }
            if let Some(reason) = &f.refusal {
                writeln!(text, "Refused — {reason}")?
            } else if f.eligible {
                writeln!(text, "Eligible for reconsideration")?
            }
        }
    }
    if let Some(applied) = &report.applied {
        write!(
            text,
            "\nCleared {} marks. Restart to validate the blocks again.",
            applied.cleared.len()
        )?;
    } else if !report.heavier.is_empty() {
        writeln!(text, "\nThe original rejection may still be correct.")?;
        writeln!(
            text,
            "Upgrade to a binary containing the relevant fix before applying."
        )?;
        if let Some(id) = selection {
            write!(
                text,
                "Run ergo-node repair {} --apply --header {}",
                dir.display(),
                hex::encode(id)
            )?;
            if let Some(path) = config {
                write!(text, " --config {}", path.display())?;
            }
        } else if report.heavier.iter().any(|f| f.eligible) {
            write!(text, "Select one eligible root with --apply --header <id>.")?;
        } else {
            write!(
                text,
                "No eligible root. Resolve the refusals before applying."
            )?;
        }
    }
    Ok(text)
}

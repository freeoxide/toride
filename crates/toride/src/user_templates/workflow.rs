//! Pure workflow compilation. No network, subprocesses, or disk writes.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Depth of optional post-install checks.
pub enum Verification {
    /// Keep integrity checks and explicitly declared checks.
    Minimal,
    #[default]
    /// Also inspect direct executable metadata.
    Quick,
    /// Ask the manager to confirm each recorded install again.
    Thorough,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Scheduling after a package failure.
pub enum OnFailure {
    /// Leave all subsequent steps pending.
    Stop,
    #[default]
    /// Only hold back descendants of failed steps.
    ContinueIndependent,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
/// Template-wide execution controls.
pub struct Policy {
    /// Verification depth.
    pub verification: Verification,
    /// Additional attempts for transient direct downloads, at most three.
    pub retries: u8,
    /// How to handle remaining steps.
    pub on_failure: OnFailure,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            verification: Verification::Quick,
            retries: 1,
            on_failure: OnFailure::ContinueIndependent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Predefined probes with no shell interpolation.
pub enum Check {
    /// Check the executable exists and has execute permission.
    Executable,
    /// Run the selected binary with a fixed --version argument.
    Version,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
/// Optional post-install check for one package.
pub struct Health {
    /// Probe to perform.
    pub check: Check,
    /// Time limit in seconds for the version command.
    pub timeout: Option<u8>,
    /// Optional literal required in version output.
    pub contains: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Operation and index in the validated template.
pub enum Kind {
    /// Package installation.
    Package(usize),
    /// Create a missing file.
    File(usize),
    /// System service operation.
    Service(usize),
    /// Firewall and SSH policy operations.
    System,
}
#[derive(Clone, Debug, PartialEq, Eq)]
/// One node in the execution graph.
pub struct Step {
    /// Unique step name in this workflow.
    pub key: String,
    /// Operation to perform.
    pub kind: Kind,
    /// Keys that must complete first.
    pub needs: Vec<String>,
    /// Additional check for a package.
    pub health: Option<Health>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
/// Validated workflow in dependency order.
pub struct Workflow {
    /// SHA-256 of the original template bytes.
    pub revision: String,
    /// Execution preferences.
    pub policy: Policy,
    /// Steps in this revision.
    pub steps: Vec<Step>,
}
impl Workflow {
    pub(super) fn compile(policy: Policy, steps: &[Step]) -> Result<Self, String> {
        if policy.retries > 3 {
            return Err("workflow retries must be between 0 and 3".into());
        }
        let mut names = BTreeMap::new();
        for (i, s) in steps.iter().enumerate() {
            if s.key.is_empty()
                || s.key.len() > 180
                || s.key.chars().any(|c| c.is_control() || c.is_whitespace())
                || names.insert(s.key.as_str(), i).is_some()
            {
                return Err(format!("invalid or duplicate step {:?}", s.key));
            }
            if let Some(check) = &s.health
                && (!matches!(check.timeout.unwrap_or(3), 1..=10)
                    || check.contains.as_ref().is_some_and(|v| {
                        v.is_empty() || v.len() > 128 || check.check != Check::Version
                    }))
            {
                return Err(format!(
                    "invalid health check for {} (timeout 1..10 seconds, contains requires version)",
                    s.key
                ));
            }
        }
        let mut incoming = vec![0usize; steps.len()];
        let mut edges = vec![Vec::new(); steps.len()];
        let mut ready = BTreeSet::new();
        for (i, s) in steps.iter().enumerate() {
            for key in &s.needs {
                let from = *names
                    .get(key.as_str())
                    .ok_or_else(|| format!("{} depends on missing step {key}", s.key))?;
                edges[from].push(i);
                incoming[i] += 1;
            }
            if incoming[i] == 0 {
                ready.insert(i);
            }
        }
        let mut ordered = Vec::new();
        while let Some(i) = ready.pop_first() {
            ordered.push(steps[i].clone());
            for &next in &edges[i] {
                incoming[next] -= 1;
                if incoming[next] == 0 {
                    ready.insert(next);
                }
            }
        }
        if ordered.len() != steps.len() {
            return Err("cyclic workflow dependencies".into());
        }
        Ok(Self {
            policy,
            steps: ordered,
            revision: String::new(),
        })
    }
}

/// The journal stores outcomes only. Never serialize template contents or command output.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    /// SHA-256 of the original template bytes.
    pub revision: String,
    /// Steps in this revision.
    pub steps: BTreeMap<String, Report>,
    /// Most recent 128 local package results.
    pub history: Vec<Event>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// One package observation.
pub struct Event {
    /// Unique step name in this workflow.
    pub key: String,
    /// Observed result.
    pub report: Report,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// Saved result of a single step.
pub struct Report {
    /// Latest outcome.
    pub status: Status,
    /// Number of attempts in this run.
    pub attempts: u8,
    /// Unix timestamp in seconds.
    pub time: u64,
    /// Manager-reported version, when available.
    pub version: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Persisted state or failure category.
pub enum Status {
    /// Started without a final checkpoint.
    Running,
    /// Operation and requested probes succeeded.
    Complete,
    /// Held by dependencies or stop policy.
    Blocked,
    /// Temporary transport failure.
    Transient,
    /// Insufficient privileges.
    Permission,
    /// Artifact verification failed.
    Integrity,
    /// Unsupported or missing dependency.
    Unavailable,
    /// Installed but failed its requested checks.
    Unhealthy,
    /// Unclassified failure.
    Failed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// How to use previous checkpoints.
pub enum Mode {
    /// Apply the whole reviewed template.
    Apply,
    /// Continue a matching checkpoint.
    Resume,
    /// Resume with permission to repair matching pinned executables.
    Heal,
}

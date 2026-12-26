use cupeler_esr::{
    DeadlineRelation, EdgeKind, EsrModel, ExploreConfig, Inconclusive, StepOutcome, explore_model,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct JobModel {
    job_requested: bool,
    job_done: bool,
    now_secs: u64,
    lease_expires_at: Option<u64>,
    request_budget: u8,
    expiry_budget: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct JobKey {
    job_requested: bool,
    job_done: bool,
    lease_rel: Option<DeadlineRelation>,
    request_budget: u8,
    expiry_budget: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JobStep {
    SubmitJob,
    Reconcile,
    ExpireLease,
    IdleTick,
}

impl EsrModel for JobModel {
    type Context = ();
    type Step = JobStep;
    type StateKey = JobKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(JobKey {
            job_requested: self.job_requested,
            job_done: self.job_done,
            lease_rel: self
                .lease_expires_at
                .map(|d| DeadlineRelation::from_now_and_deadline(self.now_secs, d)),
            request_budget: self.request_budget,
            expiry_budget: self.expiry_budget,
        })
    }

    fn observable(&self) -> Self::Observable {
        if self.job_done { "done" } else { "pending" }
    }

    fn enabled(&self) -> Vec<Self::Step> {
        let mut steps = Vec::new();
        if !self.job_requested && self.request_budget > 0 {
            steps.push(JobStep::SubmitJob);
        }
        if self.job_requested && !self.job_done {
            steps.push(JobStep::Reconcile);
        }
        if self.lease_expires_at.is_some_and(|d| self.now_secs < d)
            && !self.job_done
            && self.expiry_budget > 0
        {
            steps.push(JobStep::ExpireLease);
        }
        if !self.job_requested || self.job_done {
            steps.push(JobStep::IdleTick);
        }
        steps
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            JobStep::SubmitJob | JobStep::ExpireLease => EdgeKind::User,
            JobStep::Reconcile => EdgeKind::System,
            JobStep::IdleTick => EdgeKind::SystemTimer,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            JobStep::SubmitJob => {
                self.job_requested = true;
                self.request_budget -= 1;
                Ok(StepOutcome::no_op())
            }
            JobStep::Reconcile => {
                let needs_lease = self.lease_expires_at.is_none_or(|d| self.now_secs >= d);
                if needs_lease {
                    self.lease_expires_at = Some(self.now_secs + 30);
                } else {
                    self.job_done = true;
                    self.lease_expires_at = None;
                }
                Ok(StepOutcome::mutated())
            }
            JobStep::ExpireLease => {
                if let Some(deadline) = self.lease_expires_at {
                    self.now_secs = deadline;
                }
                self.expiry_budget -= 1;
                Ok(StepOutcome::no_op())
            }
            JobStep::IdleTick => {
                self.now_secs += 30;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            job_requested: self.job_requested,
            job_done: false,
            now_secs: 0,
            lease_expires_at: None,
            request_budget: 0,
            expiry_budget: 0,
        }
    }
}

fn main() {
    let report = explore_model(
        JobModel {
            job_requested: false,
            job_done: false,
            now_secs: 0,
            lease_expires_at: None,
            request_budget: 1,
            expiry_budget: 1,
        },
        ExploreConfig::default(),
    );
    report.assert_converges();
}

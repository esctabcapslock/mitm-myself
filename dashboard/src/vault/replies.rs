//! Applies bridge replies to the state.
use super::*;

impl Vault {
    /// Applies the replies that arrived since the last frame.
    pub(super) fn update(&mut self) {
        let mut recheck = false;
        let received: Vec<_> = self.receiver.try_iter().collect();
        for (operation, flow_id, data) in received {
            if operation.is_monitoring() {
                self.apply_monitoring(operation, data);
            } else if matches!(operation, Operation::CapsLock) {
                self.caps_lock = data.is_some_and(|value| value == [1]);
            } else if matches!(operation, Operation::BlockDomain) {
                self.apply_block_domain(data);
            } else if operation.is_list() {
                self.apply_list(operation, data);
            } else if operation.is_inspection() {
                self.apply_inspection(operation, data);
            } else if matches!(operation, Operation::FlowBody) {
                self.apply_flow_body(flow_id, data);
            } else {
                recheck |= self.apply_vault(operation, data);
            }
        }
        if recheck {
            self.send(Operation::Status, &[]);
        }
    }

    fn apply_monitoring(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        if matches!(operation, Operation::MonitoringStatus) {
            self.monitoring_polling = false;
        } else {
            self.monitoring_pending = false;
        }
        self.monitor_refresh_at = Instant::now() + Duration::from_secs(1);
        let state: Option<MonitoringState> =
            data.and_then(|value| serde_json::from_slice(&value).ok());
        if state.is_some() {
            self.monitoring_misses = 0;
            self.monitoring = state;
        } else {
            // A single missed poll keeps the last state so controls do not flicker.
            let polled = matches!(operation, Operation::MonitoringStatus);
            self.monitoring_misses = if polled {
                self.monitoring_misses.saturating_add(1)
            } else {
                3
            };
            if self.monitoring_misses >= 3 {
                self.monitoring = None;
            }
        }
        self.monitoring_failed = self.monitoring.is_none();
    }

    fn apply_block_domain(&mut self, data: Option<Vec<u8>>) {
        self.list_pending = false;
        let reply: Option<ListReply> = data.and_then(|value| serde_json::from_slice(&value).ok());
        let (tone, status) = if let Some(reply) = reply {
            if let Some(text) = reply.text.filter(|_| reply.ok) {
                self.blocked_list = Some(text.clone());
                if self.list_kind == 0 {
                    self.list_draft = text;
                    self.list_loaded = true;
                }
            }
            let tone = if !reply.ok {
                Tone::Critical
            } else if reply.pending {
                Tone::Warning
            } else {
                Tone::Good
            };
            (tone, reply.status)
        } else {
            (Tone::Critical, self.text("Could not block it.").to_owned())
        };
        self.row_notice_at = Some(Instant::now());
        self.row_notice = Some((tone, status));
    }

    fn apply_list(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        self.list_pending = false;
        let reply: Option<ListReply> = data.and_then(|value| serde_json::from_slice(&value).ok());
        match reply {
            Some(reply) => {
                if reply.ok && !matches!(operation, Operation::UpdateDomains) {
                    if let Some(text) = reply.text {
                        if self.list_kind == 0 {
                            self.blocked_list = Some(text.clone());
                        }
                        self.list_draft = text;
                    }
                    self.list_loaded = true;
                }
                self.list_status = reply.status;
            }
            None => {
                self.list_status = self.text("The vault is unavailable.").to_owned();
            }
        }
    }

    fn apply_inspection(&mut self, operation: Operation, data: Option<Vec<u8>>) {
        if matches!(operation, Operation::InspectionStatus) {
            self.inspection_polling = false;
        } else {
            self.inspection_pending = false;
        }
        self.inspection_refresh_at = Instant::now() + Duration::from_secs(1);
        if let Some(state) = data.and_then(|value| serde_json::from_slice(&value).ok()) {
            self.inspection = Some(state);
        }
    }

    fn apply_flow_body(&mut self, flow_id: Option<u64>, data: Option<Vec<u8>>) {
        if let Some((_, body)) = self
            .flow_body
            .as_mut()
            .filter(|(id, _)| Some(*id) == flow_id)
        {
            *body = data
                .and_then(|value| serde_json::from_slice::<Option<String>>(&value).ok())
                .flatten()
                .or_else(|| Some(String::new()))
                .map(Preview::new);
        }
    }

    /// Applies a reply about the vault itself. Returns true if access should be checked again.
    fn apply_vault(&mut self, operation: Operation, data: Option<Vec<u8>>) -> bool {
        let mut recheck = false;
        let quiet =
            matches!(operation, Operation::History) && std::mem::take(&mut self.history_polling);
        if !quiet {
            self.busy = false;
            self.failed = data.is_none();
        }
        match operation {
            Operation::Status => {
                self.access = data.and_then(|value| serde_json::from_slice(&value).ok());
                self.failed = self.access.is_none();
            }
            Operation::TouchId | Operation::UnlockEnroll => {
                self.unlocked = data.is_some();
                if self.unlocked {
                    self.vault_exit = None;
                }
                let result: Option<Unlocked> =
                    data.and_then(|value| serde_json::from_slice(&value).ok());
                if let Some(result) = result {
                    self.touch_id_enabled = result.touch_id_enabled;
                    self.touch_status = if result.enrollment_failed {
                        self.text(
                            "Touch ID setup did not complete. Your vault password still works.",
                        )
                    } else if self.enroll_touch_id && result.touch_id_enabled {
                        self.text("Touch ID is enabled for this vault.")
                    } else {
                        ""
                    }
                    .to_owned();
                }
                self.enroll_touch_id = false;
            }
            Operation::DisableTouchId => {
                if data.is_some() {
                    self.touch_id_enabled = false;
                }
                self.touch_status = if data.is_some() {
                    self.text("Touch ID is disabled for this vault.")
                } else {
                    self.text("Could not disable Touch ID.")
                }
                .to_owned();
            }
            Operation::Reset => {
                self.blocked_list = None;
                self.access = None;
                self.touch_id_enabled = false;
                self.touch_status = if data.is_some() {
                    self.text("Vault reset. Create a new password to get started.")
                } else {
                    self.text("Vault reset was not completed.")
                }
                .to_owned();
                recheck = true;
            }
            Operation::History
                if data
                    .as_deref()
                    .is_some_and(|data| data.starts_with(VAULT_RESTARTED)) =>
            {
                // The vault process ended and came back locked; the app already stopped
                // inspection, so connections pass through until it is unlocked again.
                self.reset_unlocked_state();
                let detail = data
                    .as_deref()
                    .map_or(&[][..], |data| &data[VAULT_RESTARTED.len()..]);
                self.vault_exit = Some(serde_json::from_slice(detail).unwrap_or(VaultExit {
                    reason: String::new(),
                    report: None,
                }));
                recheck = true;
            }
            Operation::History => {
                self.refresh_at = Instant::now() + Duration::from_secs(2);
                if let Some(data) = data {
                    let snapshot = serde_json::from_slice(&data).ok();
                    self.failed = snapshot.is_none();
                    if snapshot.is_some() {
                        self.history = snapshot;
                    }
                }
            }
            Operation::Lock if data.is_some() => self.reset_unlocked_state(),
            Operation::ClearHistory if data.is_some() => {
                self.history = Some(Snapshot::default());
                self.history_filter.clear();
                self.close_connection();
                self.history_limit = HISTORY_PAGE_SIZE;
                self.refresh_at = Instant::now();
            }
            _ => {}
        }
        recheck
    }

    /// Forgets everything that needs the vault unlocked.
    pub(super) fn reset_unlocked_state(&mut self) {
        self.unlocked = false;
        self.history = None;
        self.history_filter.clear();
        self.close_connection();
        self.history_limit = HISTORY_PAGE_SIZE;
        self.access = None;
        self.inspection = None;
        self.list_loaded = false;
        self.list_draft.clear();
        self.blocked_list = None;
        self.list_status.clear();
    }
}

CREATE INDEX events_agent_boot_pid_start_idx
    ON events (agent_id, boot_id, pid, process_start_time);

CREATE INDEX events_agent_boot_ppid_idx
    ON events (agent_id, boot_id, ppid);

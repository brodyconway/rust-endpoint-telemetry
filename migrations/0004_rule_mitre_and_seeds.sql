ALTER TABLE rules ADD COLUMN mitre_techniques TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE alerts ADD COLUMN seq BIGSERIAL;

CREATE INDEX alerts_seq_desc_idx ON alerts (seq DESC);
CREATE INDEX alerts_agent_id_idx ON alerts (agent_id);
CREATE INDEX alerts_rule_id_idx ON alerts (rule_id);

INSERT INTO rules (id, name, description, event_type, severity, definition, mitre_techniques, enabled) VALUES
(
    '00000000-0000-0000-0000-0000000000a1',
    'Execution from temporary directory',
    'Process launched from /tmp or /dev/shm',
    'process_exec',
    'high',
    '{"any":[{"field":"executable","operator":"starts_with","value":"/tmp/"},{"field":"executable","operator":"starts_with","value":"/dev/shm/"}]}',
    ARRAY['T1059.004'],
    TRUE
),
(
    '00000000-0000-0000-0000-0000000000a2',
    'Access to /etc/shadow',
    'Attempted read of the shadow password file',
    'file_open',
    'high',
    '{"all":[{"field":"path","operator":"equals","value":"/etc/shadow"}]}',
    ARRAY['T1003.008'],
    TRUE
),
(
    '00000000-0000-0000-0000-0000000000a3',
    'SSH authorized_keys modification',
    'Opening of an SSH authorized_keys file',
    'file_open',
    'high',
    '{"all":[{"field":"path","operator":"contains","value":"authorized_keys"}]}',
    ARRAY['T1098.004'],
    TRUE
),
(
    '00000000-0000-0000-0000-0000000000a4',
    'Cron persistence directory activity',
    'File activity in cron persistence directories',
    'file_open',
    'medium',
    '{"any":[{"field":"path","operator":"starts_with","value":"/etc/cron.d/"},{"field":"path","operator":"starts_with","value":"/etc/cron.daily/"},{"field":"path","operator":"starts_with","value":"/etc/cron.hourly/"},{"field":"path","operator":"starts_with","value":"/etc/cron.weekly/"},{"field":"path","operator":"starts_with","value":"/etc/cron.monthly/"},{"field":"path","operator":"starts_with","value":"/var/spool/cron/"},{"field":"path","operator":"starts_with","value":"/etc/crontab"}]}',
    ARRAY['T1053.003'],
    TRUE
),
(
    '00000000-0000-0000-0000-0000000000a5',
    'Shell process outbound connection',
    'Outbound network connection initiated by a shell process',
    'network_connect',
    'high',
    '{"all":[{"field":"executable","operator":"in","value":["/bin/sh","/bin/bash","/bin/dash","/bin/zsh","/usr/bin/bash","/usr/bin/sh","/usr/bin/zsh"]}]}',
    ARRAY['T1059.004'],
    TRUE
);

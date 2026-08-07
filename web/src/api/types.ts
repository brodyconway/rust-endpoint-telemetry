export type Severity = "critical" | "high" | "medium" | "low";

export interface AgentRow {
  id: string;
  hostname: string;
  boot_id: string | null;
  public_key: string | null;
  os: string | null;
  kernel_version: string | null;
  enrolled_at: string;
  last_seen_at: string;
}

export interface EventRow {
  event_id: string;
  agent_id: string;
  batch_id: string;
  sequence_number: number;
  schema_version: number;
  observed_at: number;
  hostname: string;
  boot_id: string;
  pid: number;
  ppid: number;
  uid: number;
  process_start_time: number;
  executable: string;
  event_type: string;
  payload: Record<string, unknown>;
  received_at: string;
}

export interface AlertRow {
  id: string;
  rule_id: string;
  rule_name: string;
  severity: string;
  mitre_techniques: string[];
  event_id: string;
  agent_id: string;
  event_type: string;
  executable: string;
  observed_at: number;
  created_at: string;
}

export interface AlertDetail {
  id: string;
  rule_id: string;
  rule_name: string;
  rule_description: string | null;
  severity: string;
  mitre_techniques: string[];
  agent_id: string;
  created_at: string;
  event: EventRow;
}

export type Operator =
  | "equals"
  | "not_equals"
  | "contains"
  | "starts_with"
  | "in"
  | "greater_than"
  | "less_than";

export interface Condition {
  field: string;
  operator: Operator;
  value: unknown;
}

export type ConditionNode =
  | { all: ConditionNode[] }
  | { any: ConditionNode[] }
  | Condition;

export interface RuleView {
  id: string;
  name: string;
  description: string | null;
  event_type: string | null;
  conditions: ConditionNode;
  severity: string;
  mitre_techniques: string[];
  enabled: boolean;
  created_at: string;
}

export interface RuleInput {
  name: string;
  description?: string | null;
  event_type?: string | null;
  conditions: ConditionNode;
  severity: string;
  mitre_techniques: string[];
  enabled: boolean;
}

export interface VolumeBucket {
  bucket_start: number;
  count: number;
}

export interface Overview {
  agents_total: number;
  agents_online: number;
  events_total: number;
  alerts_total: number;
  alerts_by_severity: Record<string, number>;
  event_volume: VolumeBucket[];
  recent_alerts: AlertRow[];
}

export interface TimelineEvent {
  event_id: string;
  role: string;
  process_instance_id: string;
  pid: number;
  ppid: number;
  process_start_time: number;
  executable: string;
  event_type: string;
  observed_at: number;
  sequence_number: number;
  payload: Record<string, unknown>;
}

export interface TimelineResponse {
  alert: {
    id: string;
    rule_id: string;
    rule_name: string;
    severity: string;
    agent_id: string;
    created_at: string;
  };
  trigger_process_instance_id: string;
  events: TimelineEvent[];
}

export interface ProcessNode {
  process_instance_id: string;
  pid: number;
  ppid: number;
  executable: string;
  process_start_time: number;
  event_count: number;
  is_trigger: boolean;
  children: ProcessNode[];
}

export interface ProcessTreeResponse {
  alert: TimelineResponse["alert"];
  root: ProcessNode;
}

export interface Cursor<T> {
  rows: T[];
  next_cursor: string | null;
}

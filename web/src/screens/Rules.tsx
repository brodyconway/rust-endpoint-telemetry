import { useState } from "react";

import {
  useCreateRule,
  useDeleteRule,
  useRules,
  useUpdateRule,
} from "../api/hooks";
import type {
  Condition,
  ConditionNode,
  Operator,
  RuleInput,
  RuleView,
} from "../api/types";
import { Empty, ErrorNote, MitreTag, Panel, SeverityBadge } from "../components/ui";
import { SEVERITIES } from "../lib/format";

const OPERATORS: Operator[] = [
  "equals",
  "not_equals",
  "contains",
  "starts_with",
  "in",
  "greater_than",
  "less_than",
];

const FIELDS = [
  "executable",
  "command_line",
  "path",
  "flags",
  "pid",
  "ppid",
  "uid",
  "hostname",
  "event_type",
  "exit_code",
  "destination_ip",
  "destination_port",
  "protocol",
];

const EVENT_TYPES = ["", "process_exec", "process_exit", "file_open", "network_connect"];

type DraftLeaf = { field: string; operator: Operator; value: string };
type DraftNode =
  | { kind: "all" | "any"; children: DraftNode[] }
  | { kind: "leaf"; leaf: DraftLeaf };

interface Draft {
  id?: string;
  name: string;
  description: string;
  event_type: string;
  severity: string;
  mitre: string;
  enabled: boolean;
  root: DraftNode;
}

function emptyDraft(): Draft {
  return {
    name: "",
    description: "",
    event_type: "",
    severity: "high",
    mitre: "",
    enabled: true,
    root: {
      kind: "all",
      children: [{ kind: "leaf", leaf: { field: "executable", operator: "equals", value: "" } }],
    },
  };
}

export function Rules() {
  const { data: rules, isLoading, error } = useRules();
  const [draft, setDraft] = useState<Draft | null>(null);
  const update = useUpdateRule();
  const del = useDeleteRule();

  function toggle(rule: RuleView) {
    update.mutate({ id: rule.id, input: { ...toInput(rule), enabled: !rule.enabled } });
  }

  return (
    <div className="space-y-5">
      <header className="flex items-end justify-between">
        <div>
          <div className="eyebrow">detection logic</div>
          <h1 className="font-display text-2xl font-bold tracking-tight">Rules</h1>
        </div>
        <button className="btn btn-primary" onClick={() => setDraft(emptyDraft())}>
          + New rule
        </button>
      </header>

      {error && <ErrorNote message="Couldn't load rules." />}

      <div className="grid gap-4 lg:grid-cols-[1fr_420px]">
        <Panel className="overflow-hidden">
          {isLoading ? (
            <Empty message="Loading rules…" />
          ) : !rules || rules.length === 0 ? (
            <Empty message="No rules yet. Create one to start detecting." />
          ) : (
            <ul className="divide-y divide-border">
              {rules.map((rule) => (
                <li key={rule.id} className="flex items-center gap-3 px-4 py-3">
                  <Switch on={rule.enabled} onClick={() => toggle(rule)} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium">{rule.name}</span>
                      {rule.event_type && (
                        <span className="font-mono text-[11px] text-muted">
                          {rule.event_type}
                        </span>
                      )}
                    </div>
                    {rule.mitre_techniques.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {rule.mitre_techniques.map((t) => (
                          <MitreTag key={t} technique={t} />
                        ))}
                      </div>
                    )}
                  </div>
                  <SeverityBadge severity={rule.severity} />
                  <button
                    className="btn h-7 text-[12px]"
                    onClick={() => setDraft(toDraft(rule))}
                  >
                    Edit
                  </button>
                  <button
                    className="btn btn-danger h-7 text-[12px]"
                    onClick={() => del.mutate(rule.id)}
                  >
                    Delete
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        {draft ? (
          <RuleEditor
            key={draft.id ?? "new"}
            draft={draft}
            onClose={() => setDraft(null)}
          />
        ) : (
          <Panel className="flex items-center justify-center p-8">
            <p className="text-center text-sm text-muted">
              Select a rule to edit, or create a new detection.
            </p>
          </Panel>
        )}
      </div>
    </div>
  );
}

function RuleEditor({ draft, onClose }: { draft: Draft; onClose: () => void }) {
  const [form, setForm] = useState<Draft>(draft);
  const create = useCreateRule();
  const update = useUpdateRule();
  const pending = create.isPending || update.isPending;
  const failed = create.isError || update.isError;

  function save() {
    const input = draftToInput(form);
    const done = () => onClose();
    if (form.id) {
      update.mutate({ id: form.id, input }, { onSuccess: done });
    } else {
      create.mutate(input, { onSuccess: done });
    }
  }

  return (
    <Panel className="flex flex-col p-5">
      <datalist id="rule-fields">
        {FIELDS.map((field) => (
          <option key={field} value={field} />
        ))}
      </datalist>

      <div className="mb-4 flex items-center justify-between">
        <div className="eyebrow">{form.id ? "edit rule" : "new rule"}</div>
        <button className="btn h-7 text-[12px]" onClick={onClose}>
          Close
        </button>
      </div>

      <div className="space-y-3">
        <label className="block space-y-1">
          <span className="eyebrow">name</span>
          <input
            className="field w-full"
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            placeholder="Suspicious curl execution"
          />
        </label>

        <label className="block space-y-1">
          <span className="eyebrow">description</span>
          <input
            className="field w-full"
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
            placeholder="What this detects"
          />
        </label>

        <div className="grid grid-cols-2 gap-3">
          <label className="block space-y-1">
            <span className="eyebrow">event type</span>
            <select
              className="field w-full"
              value={form.event_type}
              onChange={(e) => setForm({ ...form, event_type: e.target.value })}
            >
              {EVENT_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t === "" ? "any" : t}
                </option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="eyebrow">severity</span>
            <select
              className="field w-full"
              value={form.severity}
              onChange={(e) => setForm({ ...form, severity: e.target.value })}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
        </div>

        <label className="block space-y-1">
          <span className="eyebrow">mitre techniques</span>
          <input
            className="field w-full"
            value={form.mitre}
            onChange={(e) => setForm({ ...form, mitre: e.target.value })}
            placeholder="T1059.004, T1071"
          />
        </label>

        <div className="space-y-1">
          <span className="eyebrow">conditions</span>
          <div className="rounded border border-border bg-bg p-3">
            <NodeEditor
              node={form.root}
              onChange={(root) => setForm({ ...form, root })}
            />
          </div>
        </div>

        {failed && <ErrorNote message="The server rejected this rule. Check the fields." />}

        <div className="flex items-center justify-between pt-1">
          <label className="flex items-center gap-2 text-sm text-muted">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
            />
            enabled
          </label>
          <button
            className="btn btn-primary"
            onClick={save}
            disabled={pending || !form.name.trim()}
          >
            {pending ? "Saving…" : form.id ? "Save changes" : "Create rule"}
          </button>
        </div>
      </div>
    </Panel>
  );
}

function NodeEditor({
  node,
  onChange,
  onRemove,
}: {
  node: DraftNode;
  onChange: (node: DraftNode) => void;
  onRemove?: () => void;
}) {
  if (node.kind === "leaf") {
    const { leaf } = node;
    return (
      <div className="flex flex-wrap items-center gap-1.5">
        <input
          className="field h-8 w-32"
          list="rule-fields"
          value={leaf.field}
          onChange={(e) => onChange({ kind: "leaf", leaf: { ...leaf, field: e.target.value } })}
        />
        <select
          className="field h-8"
          value={leaf.operator}
          onChange={(e) =>
            onChange({ kind: "leaf", leaf: { ...leaf, operator: e.target.value as Operator } })
          }
        >
          {OPERATORS.map((op) => (
            <option key={op} value={op}>
              {op}
            </option>
          ))}
        </select>
        <input
          className="field h-8 flex-1"
          value={leaf.value}
          placeholder={leaf.operator === "in" ? "a, b, c" : "value"}
          onChange={(e) => onChange({ kind: "leaf", leaf: { ...leaf, value: e.target.value } })}
        />
        {onRemove && (
          <button className="btn btn-danger h-8 w-8 px-0" onClick={onRemove}>
            ×
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-2 rounded border border-border/70 p-2">
      <div className="flex items-center gap-2">
        <select
          className="field h-8"
          value={node.kind}
          onChange={(e) => onChange({ ...node, kind: e.target.value as "all" | "any" })}
        >
          <option value="all">match ALL of</option>
          <option value="any">match ANY of</option>
        </select>
        <div className="ml-auto flex gap-1.5">
          <button
            className="btn h-8 text-[12px]"
            onClick={() =>
              onChange({
                ...node,
                children: [
                  ...node.children,
                  { kind: "leaf", leaf: { field: "executable", operator: "equals", value: "" } },
                ],
              })
            }
          >
            + condition
          </button>
          <button
            className="btn h-8 text-[12px]"
            onClick={() =>
              onChange({
                ...node,
                children: [
                  ...node.children,
                  {
                    kind: "all",
                    children: [
                      { kind: "leaf", leaf: { field: "executable", operator: "equals", value: "" } },
                    ],
                  },
                ],
              })
            }
          >
            + group
          </button>
          {onRemove && (
            <button className="btn btn-danger h-8 w-8 px-0" onClick={onRemove}>
              ×
            </button>
          )}
        </div>
      </div>
      <div className="space-y-2 pl-2">
        {node.children.map((child, index) => (
          <NodeEditor
            key={index}
            node={child}
            onChange={(next) =>
              onChange({
                ...node,
                children: node.children.map((c, i) => (i === index ? next : c)),
              })
            }
            onRemove={
              node.children.length > 1
                ? () =>
                    onChange({
                      ...node,
                      children: node.children.filter((_, i) => i !== index),
                    })
                : undefined
            }
          />
        ))}
      </div>
    </div>
  );
}

function Switch({ on, onClick }: { on: boolean; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      role="switch"
      aria-checked={on}
      className="relative h-5 w-9 shrink-0 rounded-full border border-border transition-colors"
      style={{ backgroundColor: on ? "color-mix(in srgb, var(--signal) 30%, transparent)" : "var(--surface-2)" }}
    >
      <span
        className="absolute top-0.5 h-3.5 w-3.5 rounded-full transition-all"
        style={{
          left: on ? "18px" : "2px",
          backgroundColor: on ? "var(--signal)" : "var(--muted)",
        }}
      />
    </button>
  );
}

function coerceScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed !== "" && /^-?\d+$/.test(trimmed)) return Number(trimmed);
  return raw;
}

function coerceValue(raw: string, operator: Operator): unknown {
  if (operator === "in") {
    return raw
      .split(",")
      .map((part) => part.trim())
      .filter((part) => part.length > 0)
      .map(coerceScalar);
  }
  return coerceScalar(raw);
}

function valueToString(value: unknown): string {
  if (Array.isArray(value)) return value.map((v) => String(v)).join(", ");
  if (value === null || value === undefined) return "";
  return String(value);
}

function nodeToCondition(node: DraftNode): ConditionNode {
  if (node.kind === "leaf") {
    return {
      field: node.leaf.field,
      operator: node.leaf.operator,
      value: coerceValue(node.leaf.value, node.leaf.operator),
    };
  }
  const children = node.children.map(nodeToCondition);
  return node.kind === "all" ? { all: children } : { any: children };
}

function conditionToNode(condition: ConditionNode): DraftNode {
  if ("all" in condition) {
    return { kind: "all", children: condition.all.map(conditionToNode) };
  }
  if ("any" in condition) {
    return { kind: "any", children: condition.any.map(conditionToNode) };
  }
  const leaf = condition as Condition;
  return {
    kind: "leaf",
    leaf: {
      field: leaf.field,
      operator: leaf.operator,
      value: valueToString(leaf.value),
    },
  };
}

function draftToInput(form: Draft): RuleInput {
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    event_type: form.event_type || null,
    conditions: nodeToCondition(form.root),
    severity: form.severity,
    mitre_techniques: form.mitre
      .split(",")
      .map((t) => t.trim())
      .filter((t) => t.length > 0),
    enabled: form.enabled,
  };
}

function toInput(rule: RuleView): RuleInput {
  return {
    name: rule.name,
    description: rule.description,
    event_type: rule.event_type,
    conditions: rule.conditions,
    severity: rule.severity,
    mitre_techniques: rule.mitre_techniques,
    enabled: rule.enabled,
  };
}

function toDraft(rule: RuleView): Draft {
  return {
    id: rule.id,
    name: rule.name,
    description: rule.description ?? "",
    event_type: rule.event_type ?? "",
    severity: rule.severity,
    mitre: rule.mitre_techniques.join(", "),
    enabled: rule.enabled,
    root: conditionToNode(rule.conditions),
  };
}

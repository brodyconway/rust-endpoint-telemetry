import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { api, buildQuery } from "./client";
import type {
  AgentRow,
  AlertDetail,
  AlertRow,
  EventRow,
  Overview,
  ProcessTreeResponse,
  RuleInput,
  RuleView,
  TimelineResponse,
} from "./types";

export interface EventFilters {
  agent_id?: string;
  event_type?: string;
  pid?: number;
  executable?: string;
  start_time?: number;
  end_time?: number;
}

export interface AlertFilters {
  agent_id?: string;
  rule_id?: string;
  severity?: string;
}

const PAGE_SIZE = 50;

export function useOverview() {
  return useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<Overview>("/v1/stats/overview"),
    refetchInterval: 15000,
  });
}

export function useAgents() {
  return useQuery({
    queryKey: ["agents"],
    queryFn: () => api.get<AgentRow[]>("/v1/agents"),
    refetchInterval: 30000,
  });
}

export function useEvents(filters: EventFilters) {
  return useInfiniteQuery({
    queryKey: ["events", filters],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      api.get<{ events: EventRow[]; next_cursor: string | null }>(
        `/v1/events${buildQuery({ ...filters, limit: PAGE_SIZE, cursor: pageParam })}`,
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export function useAlerts(filters: AlertFilters) {
  return useInfiniteQuery({
    queryKey: ["alerts", filters],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      api.get<{ alerts: AlertRow[]; next_cursor: string | null }>(
        `/v1/alerts${buildQuery({ ...filters, limit: PAGE_SIZE, cursor: pageParam })}`,
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
}

export function useAlertDetail(id: string | undefined) {
  return useQuery({
    queryKey: ["alert", id],
    queryFn: () => api.get<AlertDetail>(`/v1/alerts/${id}`),
    enabled: Boolean(id),
  });
}

export function useTimeline(alertId: string | undefined) {
  return useQuery({
    queryKey: ["timeline", alertId],
    queryFn: () => api.get<TimelineResponse>(`/v1/investigations/${alertId}/timeline`),
    enabled: Boolean(alertId),
  });
}

export function useProcessTree(alertId: string | undefined) {
  return useQuery({
    queryKey: ["process-tree", alertId],
    queryFn: () =>
      api.get<ProcessTreeResponse>(`/v1/investigations/${alertId}/process-tree`),
    enabled: Boolean(alertId),
  });
}

export function useRules() {
  return useQuery({
    queryKey: ["rules"],
    queryFn: () => api.get<RuleView[]>("/v1/rules"),
  });
}

export function useCreateRule() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: RuleInput) => api.post<RuleView>("/v1/rules", input),
    onSuccess: () => client.invalidateQueries({ queryKey: ["rules"] }),
  });
}

export function useUpdateRule() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: RuleInput }) =>
      api.put<RuleView>(`/v1/rules/${id}`, input),
    onSuccess: () => client.invalidateQueries({ queryKey: ["rules"] }),
  });
}

export function useDeleteRule() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del(`/v1/rules/${id}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["rules"] }),
  });
}

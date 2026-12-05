import { RelayError, TaskState } from "./types";

export const ALLOWED_TASK_TRANSITIONS: Record<TaskState, readonly TaskState[]> = {
  CREATED: ["VALIDATED", "CANCELLED"],
  VALIDATED: ["QUEUED", "REJECTED", "CANCELLED"],
  QUEUED: ["DELIVERED", "TIMED_OUT", "CANCELLED"],
  DELIVERED: ["ACKNOWLEDGED", "REJECTED", "QUEUED", "TIMED_OUT", "CANCELLED"],
  ACKNOWLEDGED: ["RUNNING", "COMPLETED", "FAILED", "REJECTED", "UNKNOWN", "TIMED_OUT", "CANCELLED"],
  RUNNING: ["RUNNING", "COMPLETED", "FAILED", "UNKNOWN", "TIMED_OUT", "CANCELLED"],
  COMPLETED: [],
  FAILED: [],
  REJECTED: [],
  CANCELLED: [],
  TIMED_OUT: [],
  UNKNOWN: ["CANCELLED", "COMPLETED", "FAILED"],
};

export const TERMINAL_TASK_STATES: ReadonlySet<TaskState> = new Set([
  "COMPLETED",
  "FAILED",
  "REJECTED",
  "CANCELLED",
  "TIMED_OUT",
]);

export function canTransitionTask(from: TaskState, to: TaskState): boolean {
  return ALLOWED_TASK_TRANSITIONS[from]?.includes(to) ?? false;
}

export function isTerminalTaskState(state: TaskState): boolean {
  return TERMINAL_TASK_STATES.has(state);
}

export function assertTaskTransition(from: TaskState, to: TaskState): void {
  if (!canTransitionTask(from, to)) {
    throw new RelayError(
      "INVALID_STATE_TRANSITION",
      `Invalid task state transition '${from}' -> '${to}'. Delivery, acknowledgement, running, and completion states cannot be skipped.`,
      409,
    );
  }
}

export interface CloudDispatchPayload {
  workspaceId: string;
  taskId: string;
  sessionId: string;
  senderAgentId: string;
  recipientAgentId: string;
  instruction: string;
  fileIds: string[];
  deadlineAt: number;
}

export interface CloudExecutionAdapter {
  dispatch(input: {
    endpointUrl: string;
    signingSecret: string;
    payload: CloudDispatchPayload;
  }): Promise<{ accepted: boolean; statusCode: number | null; error?: string }>;
}

// Client-safe shape of an assignee option; the lookup itself (lib/wazuh/assignees.ts) reads the
// account store on the server.

export type AssigneeCandidate = {
  username: string;
  name: string;
  roleId: string;
  roleName: string;
  /** True when the role can also change an incident, not just read it. */
  canEdit: boolean;
  /** Incidents currently assigned to them that are not closed. */
  openCount: number;
  byStatus: { open: number; investigating: number; contained: number };
};

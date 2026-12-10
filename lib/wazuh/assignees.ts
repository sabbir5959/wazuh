import { listRoles, listUsers } from '../auth/store';
import { can } from '../auth/modules';
import { listIncidents } from './incident-store';
import { isClosedStatus } from './incident-types';
import type { AssigneeCandidate } from './assignee-types';

// Who an incident can be handed to. Only real, enabled accounts whose role can actually work
// incidents — handing work to someone who cannot open the page, or to a typo, is how work gets lost.
//
// Each candidate carries their current load, so whoever assigns can see who is already busy before
// adding to the pile.

export async function listAssignees(): Promise<AssigneeCandidate[]> {
  const [users, roles, incidents] = await Promise.all([listUsers(), listRoles(), listIncidents().catch(() => [])]);
  const permissionsFor = new Map(roles.map((role) => [role.id, role.permissions]));

  const open = incidents.filter((incident) => !isClosedStatus(incident.status));

  return users
    .filter((user) => !user.disabled && can(permissionsFor.get(user.roleId), 'incidents', 'view'))
    .map((user) => {
      const mine = open.filter((incident) => incident.assignee === user.username);
      return {
        username: user.username,
        name: user.name || user.username,
        roleId: user.roleId,
        roleName: roles.find((role) => role.id === user.roleId)?.name ?? user.roleId,
        /** True when the role can also change an incident, not just read it. */
        canEdit: can(permissionsFor.get(user.roleId), 'incidents', 'edit'),
        openCount: mine.length,
        byStatus: {
          open: mine.filter((incident) => incident.status === 'open').length,
          investigating: mine.filter((incident) => incident.status === 'investigating').length,
          contained: mine.filter((incident) => incident.status === 'contained').length
        }
      };
    })
    .sort((a, b) => a.openCount - b.openCount || a.name.localeCompare(b.name));
}

/** Usernames an incident may be assigned to. Used to reject a typo before it loses someone's work. */
export async function assignableUsernames(): Promise<Set<string>> {
  return new Set((await listAssignees()).map((candidate) => candidate.username));
}

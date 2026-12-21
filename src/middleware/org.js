'use strict';

const { OrgMember, WorkspaceMember } = require('../models');
const { transaction } = require('../db/postgres');
const { enforceSsoForOrg, enforceSsoForWorkspace } = require('../lib/policy');
const { isTemporaryExpired, revokeOrgAccessForAccount } = require('../lib/org-membership');
const { getPermissionsForAccount } = require('../lib/org-admin-roles');

async function requireOrgMember(req, reply) {
  const orgId = req.params.id;

  if (!orgId) {
    return reply.status(400).send({ error: 'missing_org_id' });
  }

  const membership = await OrgMember.findOne({
    org_id: orgId,
    account_id: req.userId,
  }).lean();

  if (!membership) {
    return reply.status(403).send({ error: 'not_org_member' });
  }
  if (isTemporaryExpired(membership)) {
    await transaction((client) => revokeOrgAccessForAccount(client, req.userId, orgId));
    return reply.status(403).send({ error: 'org_membership_expired' });
  }
  if (!await enforceSsoForOrg(req, reply, orgId)) return;

  req.orgId = orgId;
  req.orgRole = membership.role;
  req.orgMembership = membership;
}

// Owner/admin always hold every admin permission. Custom scoped roles grant
// only the permissions explicitly assigned; they never confer owner/admin.
async function hasOrgPermission(orgId, accountId, role, permission) {
  if (role === 'owner' || role === 'admin') return true;
  if (role === 'temporary_member') return false;
  const permissions = await getPermissionsForAccount(orgId, accountId);
  return permissions.has(permission);
}

function requireOrgPermission(permission, options = {}) {
  return async function orgPermissionGuard(req, reply) {
    await requireOrgMember(req, reply);
    if (reply.sent) return;

    if (['owner', 'admin'].includes(req.orgRole)) return;
    if (options.allowMembershipAdmin && req.orgRole === 'membership_admin') return;
    if (await hasOrgPermission(req.orgId, req.userId, req.orgRole, permission)) return;

    return reply.status(403).send({ error: 'org_admin_required' });
  };
}

async function requireOrgAdmin(req, reply) {
  await requireOrgMember(req, reply);
  if (reply.sent) return;

  if (!['owner', 'admin'].includes(req.orgRole)) {
    return reply.status(403).send({ error: 'org_admin_required' });
  }
}

async function requireOrgPeopleAdmin(req, reply) {
  await requireOrgMember(req, reply);
  if (reply.sent) return;

  if (['owner', 'admin', 'membership_admin'].includes(req.orgRole)) return;
  if (await hasOrgPermission(req.orgId, req.userId, req.orgRole, 'people.manage')) return;
  return reply.status(403).send({ error: 'org_admin_required' });
}

async function requireOrgOwner(req, reply) {
  await requireOrgMember(req, reply);
  if (reply.sent) return;

  if (req.orgRole !== 'owner') {
    return reply.status(403).send({ error: 'org_owner_required' });
  }
}

async function requireWorkspaceMember(req, reply, workspaceId) {
  const membership = await WorkspaceMember.findOne({
    workspaceId,
    accountId: req.userId,
  }).lean();

  if (!membership) {
    return reply.status(403).send({ error: 'not_workspace_member' });
  }
  if (!await enforceSsoForWorkspace(req, reply, workspaceId)) return;

  return membership;
}

async function requireWorkspaceWriter(req, reply, workspaceId) {
  const membership = await requireWorkspaceMember(req, reply, workspaceId);
  if (reply.sent) return null;

  if (!['owner', 'editor'].includes(membership.role)) {
    return reply.status(403).send({ error: 'workspace_write_forbidden' });
  }

  return membership;
}

async function requireWorkspaceOwner(req, reply, workspaceId) {
  const membership = await requireWorkspaceMember(req, reply, workspaceId);
  if (reply.sent) return null;

  if (membership.role !== 'owner') {
    return reply.status(403).send({ error: 'not_workspace_owner' });
  }

  return membership;
}

module.exports = {
  requireOrgMember,
  requireOrgAdmin,
  requireOrgPeopleAdmin,
  requireOrgOwner,
  requireOrgPermission,
  hasOrgPermission,
  requireWorkspaceMember,
  requireWorkspaceWriter,
  requireWorkspaceOwner,
};

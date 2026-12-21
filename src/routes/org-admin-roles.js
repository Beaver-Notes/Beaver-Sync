'use strict';

const crypto = require('crypto');
const { OrgMember, OrgSubscription } = require('../models');
const { query, transaction } = require('../db/postgres');
const { requireOrgOwner, requireOrgPermission } = require('../middleware/org');
const { isEnterpriseMode } = require('../lib/license');
const {
  ADMIN_PERMISSIONS,
  BUILTIN_ROLES,
  serializeBuiltin,
  normalizeRoleId,
  resolveRolesForOrg,
} = require('../lib/org-admin-roles');
const { audit } = require('../lib/audit');

const ALLOWED_PERMISSIONS = new Set(ADMIN_PERMISSIONS);
const ROLES_BODY_LIMIT = parseInt(process.env.ADMIN_ROLES_BODY_LIMIT_BYTES ?? '16384', 10);

const routeOptions = {
  config: {
    security: { public: false },
    rateLimit: {
      max: parseInt(process.env.ADMIN_RATE_LIMIT_PER_MINUTE ?? '30', 10),
      timeWindow: '1 minute',
    },
  },
  bodyLimit: ROLES_BODY_LIMIT,
};

function isEnterpriseOrg(orgSub) {
  if (isEnterpriseMode()) return true;
  return (orgSub?.plan || 'free') === 'enterprise';
}

async function requireEnterpriseOrg(req, reply) {
  const sub = await OrgSubscription.findOne({ orgId: req.orgId }).lean();
  if (!isEnterpriseOrg(sub)) {
    reply.status(403).send({
      error: 'enterprise_plan_required',
      message: 'Custom organization roles require an Enterprise organization plan.',
    });
    return false;
  }
  return true;
}

function validateName(raw) {
  if (typeof raw !== 'string') return { error: 'name is required.' };
  const name = raw.trim();
  // eslint-disable-next-line no-control-regex
  if (!name || name.length > 100 || /[\x00-\x1F\x7F]/.test(name)) {
    return { error: 'name must be 1-100 characters without control characters.' };
  }
  return { name };
}

function validatePermissions(raw) {
  if (!Array.isArray(raw)) return { error: 'permissions must be an array.' };
  if (raw.length > ADMIN_PERMISSIONS.length * 2) return { error: 'permissions contains too many entries.' };
  const permissions = [];
  for (const p of raw) {
    if (typeof p !== 'string' || !ALLOWED_PERMISSIONS.has(p)) {
      return { error: `Unsupported permission: ${String(p).slice(0, 64)}` };
    }
    if (!permissions.includes(p)) permissions.push(p);
  }
  return { permissions };
}

function serializeRole(row) {
  return {
    id: row.id,
    name: row.name,
    permissions: Array.isArray(row.permissions) ? row.permissions : [],
    builtin: false,
  };
}

async function orgAdminRoleRoutes(app) {
  await app.register(require('../middleware/auth'));

  const ownerOnly = { preHandler: [app.authenticate, requireOrgOwner] };
  const readRoles = { preHandler: [app.authenticate, requireOrgPermission('people.manage')] };

  app.get('/organizations/:id/admin-roles', {
    ...routeOptions,
    ...readRoles,
  }, async (req, reply) => {
    const { rows } = await query(
      'SELECT id, name, permissions FROM org_admin_roles WHERE org_id = $1 ORDER BY created_at ASC, id ASC',
      [req.orgId]
    );
    const roles = [
      ...rows.map(serializeRole),
      ...BUILTIN_ROLES.map(serializeBuiltin),
    ];
    return reply.send({ roles });
  });

  app.post('/organizations/:id/admin-roles', {
    ...routeOptions,
    ...ownerOnly,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const body = req.body || {};
    const nameCheck = validateName(body.name);
    if (nameCheck.error) return reply.status(400).send({ error: 'validation_error', message: nameCheck.error });
    const permCheck = validatePermissions(body.permissions === undefined ? [] : body.permissions);
    if (permCheck.error) return reply.status(400).send({ error: 'validation_error', message: permCheck.error });

    const role = {
      id: crypto.randomUUID(),
      orgId: req.orgId,
      name: nameCheck.name,
      permissions: permCheck.permissions,
      createdAt: new Date(),
    };
    await query(
      'INSERT INTO org_admin_roles (id, org_id, name, permissions, created_at) VALUES ($1,$2,$3,$4::jsonb,$5)',
      [role.id, role.orgId, role.name, JSON.stringify(role.permissions), role.createdAt]
    );
    audit(req, 'admin_role_created', { roleId: role.id, permissions: role.permissions });
    return reply.status(201).send(serializeRole(role));
  });

  app.patch('/organizations/:id/admin-roles/:roleId', {
    ...routeOptions,
    ...ownerOnly,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const { rows } = await query(
      'SELECT id, name, permissions FROM org_admin_roles WHERE org_id = $1 AND id = $2',
      [req.orgId, req.params.roleId]
    );
    if (!rows[0]) return reply.status(404).send({ error: 'not_found' });

    const body = req.body || {};
    let name = rows[0].name;
    if (body.name !== undefined) {
      const nameCheck = validateName(body.name);
      if (nameCheck.error) return reply.status(400).send({ error: 'validation_error', message: nameCheck.error });
      name = nameCheck.name;
    }
    let permissions = Array.isArray(rows[0].permissions) ? rows[0].permissions : [];
    if (body.permissions !== undefined) {
      const permCheck = validatePermissions(body.permissions);
      if (permCheck.error) return reply.status(400).send({ error: 'validation_error', message: permCheck.error });
      permissions = permCheck.permissions;
    }
    const { rows: updated } = await query(
      'UPDATE org_admin_roles SET name = $1, permissions = $2::jsonb WHERE org_id = $3 AND id = $4 RETURNING id, name, permissions',
      [name, JSON.stringify(permissions), req.orgId, req.params.roleId]
    );
    audit(req, 'admin_role_updated', { roleId: req.params.roleId, permissions });
    return reply.send(serializeRole(updated[0]));
  });

  app.delete('/organizations/:id/admin-roles/:roleId', {
    ...routeOptions,
    ...ownerOnly,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    let deleted = 0;
    await transaction(async (client) => {
      const res = await client.query(
        'DELETE FROM org_admin_roles WHERE org_id = $1 AND id = $2 RETURNING id',
        [req.orgId, req.params.roleId]
      );
      deleted = res.rowCount;
      if (deleted > 0) {
        await client.query(
          'DELETE FROM org_admin_role_assignments WHERE org_id = $1 AND role_id = $2',
          [req.orgId, req.params.roleId]
        );
      }
    });
    if (deleted === 0) return reply.status(404).send({ error: 'not_found' });
    audit(req, 'admin_role_deleted', { roleId: req.params.roleId });
    return reply.send({ deleted: true });
  });

  app.put('/organizations/:id/members/:accountId/admin-roles', {
    ...routeOptions,
    ...ownerOnly,
  }, async (req, reply) => {
    if (!await requireEnterpriseOrg(req, reply)) return;
    const { accountId } = req.params;
    const { roleIds } = req.body || {};
    if (!Array.isArray(roleIds) || roleIds.some((id) => typeof id !== 'string' || !id)) {
      return reply.status(400).send({ error: 'validation_error', message: 'roleIds must be an array of role ids.' });
    }
    const target = await OrgMember.findOne({ orgId: req.orgId, accountId }).lean();
    if (!target) return reply.status(404).send({ error: 'not_found', message: 'Member not found.' });

    const normalized = [...new Set(roleIds.map(normalizeRoleId))];
    const resolved = await resolveRolesForOrg(req.orgId, normalized);
    const resolvedIds = resolved.map((r) => r.id);
    if (resolvedIds.length !== normalized.length) {
      return reply.status(400).send({ error: 'validation_error', message: 'Unknown role id.' });
    }

    await transaction(async (client) => {
      await client.query(
        'DELETE FROM org_admin_role_assignments WHERE org_id = $1 AND account_id = $2',
        [req.orgId, accountId]
      );
      for (const roleId of resolvedIds) {
        await client.query(
          'INSERT INTO org_admin_role_assignments (org_id, account_id, role_id, created_at) VALUES ($1,$2,$3,$4)',
          [req.orgId, accountId, roleId, new Date()]
        );
      }
    });
    audit(req, 'admin_roles_assigned', { targetUserId: accountId, roleIds: resolvedIds });
    return reply.send({ accountId, roleIds: resolvedIds });
  });
}

module.exports = orgAdminRoleRoutes;

'use strict';

const { query } = require('../db/postgres');

const ADMIN_PERMISSIONS = Object.freeze([
  'people.manage',
  'policies.manage',
  'sso.manage',
  'activity.view',
  'billing.view',
  'settings.manage',
  'workspaces.manage',
]);

const BUILTIN_ROLES = Object.freeze([
  Object.freeze({ id: 'builtin:compliance', slug: 'compliance', name: 'Compliance', permissions: Object.freeze(['activity.view', 'policies.manage']) }),
  Object.freeze({ id: 'builtin:people', slug: 'people', name: 'People', permissions: Object.freeze(['people.manage']) }),
  Object.freeze({ id: 'builtin:it', slug: 'it', name: 'IT', permissions: Object.freeze(['sso.manage', 'settings.manage']) }),
  Object.freeze({ id: 'builtin:analytics', slug: 'analytics', name: 'Analytics', permissions: Object.freeze(['activity.view']) }),
  Object.freeze({ id: 'builtin:billing', slug: 'billing', name: 'Billing', permissions: Object.freeze(['billing.view']) }),
]);

function serializeBuiltin(role) {
  return {
    id: role.id,
    name: role.name,
    permissions: [...role.permissions],
    builtin: true,
    slug: role.slug,
  };
}

function findBuiltin(roleId) {
  if (typeof roleId !== 'string') return null;
  return BUILTIN_ROLES.find((r) => r.id === roleId || r.slug === roleId) || null;
}

function normalizeRoleId(roleId) {
  const builtin = findBuiltin(roleId);
  return builtin ? builtin.id : roleId;
}

async function resolveRolesForOrg(orgId, roleIds) {
  const unique = [...new Set((roleIds || []).map(normalizeRoleId))];
  if (unique.length === 0) return [];
  const { rows } = await query(
    'SELECT id, name, permissions FROM org_admin_roles WHERE org_id = $1 AND id = ANY($2::text[])',
    [orgId, unique]
  );
  const resolved = [];
  for (const id of unique) {
    const custom = rows.find((r) => r.id === id);
    if (custom) {
      resolved.push({ id: custom.id, name: custom.name, permissions: Array.isArray(custom.permissions) ? custom.permissions : [], builtin: false });
      continue;
    }
    const builtin = findBuiltin(id);
    if (builtin) resolved.push({ id: builtin.id, name: builtin.name, permissions: [...builtin.permissions], builtin: true, slug: builtin.slug });
  }
  return resolved;
}

async function getPermissionsForAccount(orgId, accountId) {
  const { rows } = await query(
    `SELECT a.role_id, r.permissions
       FROM org_admin_role_assignments a
       LEFT JOIN org_admin_roles r ON r.id = a.role_id AND r.org_id = a.org_id
      WHERE a.org_id = $1 AND a.account_id = $2`,
    [orgId, accountId]
  );
  const permissions = new Set();
  for (const row of rows) {
    if (Array.isArray(row.permissions)) {
      for (const p of row.permissions) permissions.add(p);
      continue;
    }
    const builtin = findBuiltin(row.role_id);
    if (builtin) for (const p of builtin.permissions) permissions.add(p);
  }
  return permissions;
}

async function getAssignmentsForOrg(orgId) {
  const { rows } = await query(
    'SELECT account_id, role_id FROM org_admin_role_assignments WHERE org_id = $1 ORDER BY role_id ASC',
    [orgId]
  );
  const map = new Map();
  for (const row of rows) {
    if (!map.has(row.account_id)) map.set(row.account_id, []);
    map.get(row.account_id).push(row.role_id);
  }
  return map;
}

module.exports = {
  ADMIN_PERMISSIONS,
  BUILTIN_ROLES,
  serializeBuiltin,
  normalizeRoleId,
  resolveRolesForOrg,
  getPermissionsForAccount,
  getAssignmentsForOrg,
};

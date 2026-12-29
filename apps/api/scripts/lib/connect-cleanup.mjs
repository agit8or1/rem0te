// The first tenant is shared with the browser suite. Only the actor created
// by this API run owns its fixtures, including code-paired responders.
export async function clearConnectFixtures(db, owner) {
  if (!owner) return;
  const { tenantId, createdById } = owner;
  if (!tenantId || !createdById) throw new Error('Missing Connect fixture owner');
  const where = { tenantId, createdById };
  await db.connectPairingInvite.deleteMany({ where });
  await db.connectConnection.deleteMany({ where });
  if (await db.connectConnection.count({ where })) throw new Error('Connect fixtures survived cleanup');
}

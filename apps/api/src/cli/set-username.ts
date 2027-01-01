/**
 * Set one account's sign-in name from the server host (0.323, §343,
 * `sec.username-sign-in`). The owner's request of 2026-12-30 makes sign-in a
 * username, and their own account's username is to be `admin`; migration
 * 0410 gives every existing account a username from its email, so this is the
 * one-off step after the migration:
 *
 *   sudo bash -c 'set -a; . /etc/reboot-remote/api.env; set +a; cd /opt/reboot-remote/api && node dist/cli/set-username.js --email <address> --username admin'
 *   … the same with --yes to apply.
 *
 * Without --yes it prints what it would do and changes nothing (as
 * auth-recovery.js does). It talks to the database directly (DATABASE_URL),
 * so it works with the API down. It refuses a username outside the rule
 * (3–150 of letters, digits, @ . + _ -; stored lowercased), one another
 * account holds, and one that is another account's email. The change is
 * audited USER_USERNAME_CHANGED (actorAgent `set-username`). It sets no
 * password and ends no session: a session names the account by id.
 *
 * Compiled into dist/ (src/cli) so it is present on every deployed server.
 */
import { PrismaClient } from '@prisma/client';
import { normalizeUsername, usernameRefusal } from '../auth/username';

const USAGE = `Usage: node dist/cli/set-username.js --email <address> --username <name> [--yes]
  --email <address>   the account, by its email (its contact address)
  --username <name>   the new sign-in name: 3–150 of letters, digits, @ . + _ - (stored lowercased)
  --yes               actually do it (otherwise: dry run)`;

export async function main(argv: string[], prisma?: PrismaClient): Promise<number> {
  const val = (f: string) => { const i = argv.indexOf(f); const v = i >= 0 ? argv[i + 1] : undefined; return v && !v.startsWith('--') ? v : undefined; };
  if (argv.includes('--help')) { console.log(USAGE); return 0; }
  const email = val('--email')?.trim().toLowerCase();
  const raw = val('--username');
  if (!email || raw === undefined) { console.error(USAGE); return 2; }
  const refusal = usernameRefusal(raw);
  if (refusal) { console.error(refusal); return 2; }
  const username = normalizeUsername(raw);
  if (!process.env.DATABASE_URL && !prisma) {
    console.error("DATABASE_URL is not set. Load the API environment first, e.g.:\n  sudo bash -c 'set -a; . /etc/reboot-remote/api.env; set +a; cd /opt/reboot-remote/api && node dist/cli/set-username.js --email <address> --username admin'");
    return 2;
  }
  const apply = argv.includes('--yes');
  const db = prisma ?? new PrismaClient();
  try {
    const user = await db.user.findUnique({ where: { email }, select: { id: true, username: true, status: true } });
    if (!user || user.status === 'DELETED') { console.error(`No account with email ${email}`); return 1; }
    if (user.username === username) { console.log(`That account's username is already ${username}; nothing to do.`); return 0; }
    const holder = await db.user.findFirst({ where: { OR: [{ username }, { email: username }], NOT: { id: user.id } }, select: { id: true, username: true } });
    if (holder) {
      console.error(`Refused: the username ${username} is already taken by another account (username ${holder.username}). Change that account's username first.`);
      return 1;
    }
    console.log(`${apply ? 'Changing' : 'Would change'} the username of ${email} from ${user.username} to ${username}.`);
    if (!apply) { console.log('\nDry run. Add --yes to apply.'); return 0; }
    // One transaction: the name and its audit row together, or neither.
    await db.$transaction(async (tx) => {
      await tx.user.update({ where: { id: user.id }, data: { username } });
      await tx.activityLog.create({
        data: {
          action: 'USER_USERNAME_CHANGED', resource: 'user', resourceId: user.id, actorAgent: 'set-username',
          metadata: { cli: true, from: user.username, to: username },
        },
      });
    });
    console.log('Done. Sign in with the new username (the email keeps working as well).');
    return 0;
  } catch (e) {
    // The unique index refuses a name taken between the check and the write.
    if ((e as { code?: string }).code === 'P2002') { console.error(`Refused: the username ${username} is already taken.`); return 1; }
    throw e;
  } finally {
    if (!prisma) await db.$disconnect();
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => { console.error(e); process.exit(1); },
  );
}

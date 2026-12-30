import { ConflictException } from '@nestjs/common';
import { Prisma } from '@prisma/client';

/** The two reads a username change needs; PrismaService and a transaction client both have them. */
type Db = {
  user: {
    findFirst(args: { where: Prisma.UserWhereInput; select: { id: true } }): Promise<{ id: string } | null>;
  };
};

/**
 * Refuse a username another account holds, or that is another account's
 * email (0.323, §343): sign-in looks a value up as a username first, so a
 * username equal to someone else's address would take their email sign-in.
 * `username` is already normalized (lowercase). The unique index is the last
 * word under a race; `usernameTaken` turns its refusal into the same answer.
 */
export async function assertUsernameFree(db: Db, username: string, selfId: string | null): Promise<void> {
  const notSelf = selfId ? { NOT: { id: selfId } } : {};
  const holder = await db.user.findFirst({ where: { OR: [{ username }, { email: username }], ...notSelf }, select: { id: true } });
  if (holder) throw new ConflictException({ code: 'USERNAME_TAKEN', message: 'That username is already taken.' });
}

/** A unique-index refusal on "username" as USERNAME_TAKEN; anything else unchanged. */
export function usernameTaken(e: unknown): unknown {
  if (e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
    const target = (e.meta as { target?: unknown } | undefined)?.target;
    if (Array.isArray(target) ? target.includes('username') : String(target ?? '').includes('username')) {
      return new ConflictException({ code: 'USERNAME_TAKEN', message: 'That username is already taken.' });
    }
  }
  return e;
}

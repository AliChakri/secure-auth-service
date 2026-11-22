import type { Request, Response } from 'express';
import { and, eq, sql } from 'drizzle-orm';
import bcrypt from 'bcrypt';

import { db } from '../database/index.js';
import { AppError } from '../utils/AppError.js';
import { users } from '../database/schema/users.schema.js';
import { authAccounts } from '../database/schema/index.js';
import { verifyGoogleToken } from '../utils/google-verify.js';
// import { verifyProviderToken, type LinkableProvider } from '../auth/providers.js';

const BCRYPT_ROUNDS = Math.max(Number(process.env.BCRYPT_ROUNDS) || 12, 12);


// GET /accounts
export const getLinkedAccounts = async (req: Request, res: Response) => {

    const userId = req.user?.id|| req.user?._id;

        if (!userId) {
            throw new AppError('User not found', 404);
        }

    const accounts = await db
        .select({
            id: authAccounts.id,
            provider: authAccounts.provider,
            createdAt: authAccounts.createdAt,
        })
        .from(authAccounts)
        .where(eq(authAccounts.userId, userId))
        .orderBy(authAccounts.createdAt);

    res.status(200).json({ status: 'success', data: accounts });
};

// POST /accounts/link/:provider   body: { token }
export const linkProviderAccount = async (req: Request, res: Response) => {
    const userId = req.user?.id|| req.user?._id;
    const provider = req.params.provider;
    const { token } = req.body as { token: string };

    if (token !== 'google')
        throw new AppError('Invalid Provider', 400);

    // Network call happens before opening a transaction
    const providerUserId = await verifyGoogleToken(token);

    await db.transaction(async (tx) => {
        // Locking user's row so concurrent link/unlink requests run one at a time
        const [user] = await tx
            .select({ id: users.id })
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

        if (!user) {
            throw new AppError('User not found', 404);
        }

        const [existing] = await tx
            .select({ id: authAccounts.id })
            .from(authAccounts)
            .where(
                and(
                    eq(authAccounts.userId, userId),
                    eq(authAccounts.provider, provider)
                )
            )
            .limit(1);

        if (existing) {
            throw new AppError(
                `A ${provider} account is already linked. Unlink it first.`,
                409
            );
        }

        // If this identity belongs to anyone (including a race with another user),
        // the unique index makes the insert a no-op and nothing is returned.
        const inserted = await tx
            .insert(authAccounts)
            .values({ userId, provider, providerUserId })
            .onConflictDoNothing()
            .returning({ id: authAccounts.id });

        if (inserted.length === 0) {
            // Generic on purpose: don't reveal whether the identity is registered
            throw new AppError('This account cannot be linked', 409);
        }
    });

    res.status(201).json({
        status: 'success',
        message: `${provider} account linked successfully`,
    });
};

// POST /accounts/link/local   body: { password }
export const linkLocalAccount = async (req: Request, res: Response) => {
    const userId = req.user?.id|| req.user?._id;
    const { password } = req.body as { password: string };

    // Hash outside the transaction so the row lock isn't held during bcrypt
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    await db.transaction(async (tx) => {
        const [user] = await tx
            .select({ id: users.id, passwordHash: users.passwordHash })
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

        if (!user) {
            throw new AppError('User not found', 404);
        }

        if (user.passwordHash) {
            throw new AppError(
                'Password login is already set up. Use change password instead.',
                409
            );
        }

        await tx
            .update(users)
            .set({ passwordHash, updatedAt: sql`now()` })
            .where(eq(users.id, userId));

        const inserted = await tx
            .insert(authAccounts)
            .values({ userId, provider: 'local', providerUserId: null })
            .onConflictDoNothing()
            .returning({ id: authAccounts.id });

        if (inserted.length === 0) {
            throw new AppError('Password login is already set up', 409);
        }
    });

    res.status(201).json({
        status: 'success',
        message: 'Password login added successfully',
    });
};

// DELETE /accounts/:accountId
export const unlinkAccount = async (req: Request, res: Response) => {
    const userId = req.user?.id|| req.user?._id;
    const { accountId } = req.params;

    await db.transaction(async (tx) => {
        // Lock the user row: without it, two concurrent unlinks could both
        // pass the "last method" check below and leave the user with no login.
        const [user] = await tx
            .select({ id: users.id })
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

        if (!user) {
            throw new AppError('User not found', 404);
        }

        const accounts = await tx
            .select({ id: authAccounts.id, provider: authAccounts.provider })
            .from(authAccounts)
            .where(eq(authAccounts.userId, userId));

        const target = accounts.find((a) => a.id === accountId);

        if (!target) {
            throw new AppError('Linked account not found', 404);
        }

        if (accounts.length <= 1) {
            throw new AppError('You cannot unlink your only sign-in method', 400);
        }

        await tx
            .delete(authAccounts)
            .where(
                and(eq(authAccounts.id, accountId), eq(authAccounts.userId, userId))
            );

        // Keep users.password_hash consistent with the 'local' row
        if (target.provider === 'local') {
            await tx
                .update(users)
                .set({ passwordHash: null, updatedAt: sql`now()` })
                .where(eq(users.id, userId));
        }
    });

    res.status(200).json({
        status: 'success',
        message: 'Account unlinked successfully',
    });
};
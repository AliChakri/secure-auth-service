import type { Request, Response, NextFunction } from 'express';
import { and, eq, sql } from 'drizzle-orm';
import bcrypt from 'bcrypt';

import { db } from '../database/index.js';
import { AppError } from '../utils/AppError.js'; // adjust path
import { users } from '../database/schema/users.schema.js';
import { authAccounts } from '../database/schema/index.js';
import { verifyGoogleToken } from '../utils/google-verify.js';

const pgErrorCode = (err: unknown): string | undefined => {
    const e = err as { code?: string; cause?: { code?: string } };
    return e?.code ?? e?.cause?.code;
};

// GET /accounts — list the user's linked login methods
export const getLinkedAccounts = async (
    req: Request,
    res: Response,
    next: NextFunction
): Promise<void> => {
    const userId = req.user?._id || req.user?.id; 

    if (!userId) {
        return next(new AppError('Not authenticated', 401));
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

    res.status(200).json({
        status: 'success',
        data: accounts,
    });
};

// POST /accounts/link/google — link a Google account to the logged-in user
export const linkGoogleAccount = async (
    req: Request,
    res: Response,
    next: NextFunction
): Promise<void> => {
    const userId = req.user?._id || req.user?.id; 
    const { idToken } = req.body;

    if (!userId) {
        return next(new AppError('Not authenticated', 401));
    }

    if (!idToken) {
        return next(new AppError('Google Token is required', 400));
    }

    const payload = await verifyGoogleToken(idToken);
    const { sub } = payload;

    // Is this Google identity already linked to someone?
    const [identityOwner] = await db
        .select({ userId: authAccounts.userId })
        .from(authAccounts)
        .where(
            and(
                eq(authAccounts.provider, 'google'),
                eq(authAccounts.providerUserId, sub)
            )
        )
        .limit(1);

    if (identityOwner) {
        return next(
            new AppError(
                identityOwner.userId === userId
                    ? 'Google account is already linked to your account'
                    : 'This Google account is already linked to another user',
                409
            )
        );
    }

    try {
        await db.transaction(async (tx) => {
            // Serialize link/unlink operations for this user
            await tx
                .select({ id: users.id })
                .from(users)
                .where(eq(users.id, userId))
                .for('update');

            // One Google account per user
            const [existingGoogle] = await tx
                .select({ id: authAccounts.id })
                .from(authAccounts)
                .where(
                    and(
                        eq(authAccounts.userId, userId),
                        eq(authAccounts.provider, 'google')
                    )
                )
                .limit(1);

            if (existingGoogle) {
                throw new AppError(
                    'A Google account is already linked. Unlink it first.',
                    409
                );
            }

            await tx.insert(authAccounts).values({
                userId,
                provider: 'google',
                providerUserId: sub,
            });
        });
    } catch (err) {
        // Race: identity was linked between the pre-check and the insert
        if (pgErrorCode(err) === '23505') {
            return next(
                new AppError('This Google account is already linked to a user', 409)
            );
        }
        throw err; // AppError / unexpected → global error handler
    }

    res.status(201).json({
        status: 'success',
        message: 'Google account linked successfully',
    });
};

// POST /accounts/link/local — add password login to an OAuth-only user
export const linkLocalAccount = async (
    req: Request,
    res: Response,
    next: NextFunction
): Promise<void> => {
    const userId = req.user?._id || req.user?.id; 
    const { password } = req.body;

    if (!userId) {
        return next(new AppError('Not authenticated', 401));
    }

    if (!password) {
        return next(new AppError('Password is required', 400));
    }

    // Hash outside the transaction so we don't hold the row lock during bcrypt
    const passwordHash = await bcrypt.hash(password, Number(!process.env.BCRYPT_ROUNDS));

    try {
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

            await tx.insert(authAccounts).values({
                userId,
                provider: 'local',
                providerUserId: null,
            });
        });
    } catch (err) {
        // auth_one_local_per_user
        if (pgErrorCode(err) === '23505') {
            return next(new AppError('Password login is already set up', 409));
        }
        throw err;
    }

    res.status(201).json({
        status: 'success',
        message: 'Password login added successfully',
    });
};

// DELETE /accounts/:accountId — unlink a login method
export const unlinkAccount = async (
    req: Request,
    res: Response,
    next: NextFunction
): Promise<void> => {
    const userId = req.user?._id || req.user?.id; 
    const { accountId } = req.params;

    if (!userId) {
        return next(new AppError('Not authenticated', 401));
    }

    await db.transaction(async (tx) => {
        // Lock the user row so two concurrent unlinks can't both pass the
        // "last method" check and lock the user out.
        await tx
            .select({ id: users.id })
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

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
import { SetMetadata } from '@nestjs/common';
import { API_IDENTITY_ONLY_KEY } from './route-policy';

/**
 * A reviewed API-key route that needs no scope because it answers only who
 * the key is (0.161, §152). Only the routes on IDENTITY_ONLY_ROUTES may carry
 * it; anywhere else the route counts as undeclared and is refused.
 */
export const IdentityOnly = (reason: string) => SetMetadata(API_IDENTITY_ONLY_KEY, reason);

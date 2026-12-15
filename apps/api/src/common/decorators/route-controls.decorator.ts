import { SetMetadata } from '@nestjs/common';
import type { StepUpKey } from '../../security-controls/confirm-catalog';
import { OBJECT_SCOPE_KEY, SIGNED_APPROVAL_KEY, STEP_UP_KEY, type ObjectScopeKind, type SignedApprovalKind } from '../route-controls';

/**
 * The per-route control declarations (0.203, §196). Each is required on
 * every route, on the handler or on the class (a class declaration is the
 * default for every route of the class that declares none of its own; a
 * handler's replaces it, it does not add to it). They change no behaviour:
 * the code still asks, signs and scopes as before. What they do is state
 * it, so RouteControlsInventory can refuse a route that states nothing and
 * scripts/gen-route-inventory.mjs (CI) can refuse one whose statement
 * differs from what its compiled handler reaches. common/route-controls.ts
 * holds the rules.
 */

/** The confirm catalog keys this route may ask for (assertFresh, StepUpService.assert), conditionally or not. */
export const StepUp = (key: StepUpKey, ...more: StepUpKey[]) => SetMetadata(STEP_UP_KEY, [key, ...more]);
/** This route asks for no step-up. */
export const NoStepUp = () => SetMetadata(STEP_UP_KEY, []);

/** This route submits a job plan (`plan`) or a patch policy (`policy`) for the approval signer to sign. */
export const SignedApproval = (kind: SignedApprovalKind, ...more: SignedApprovalKind[]) => SetMetadata(SIGNED_APPROVAL_KEY, [kind, ...more]);
/** This route submits nothing for the approval signer to sign. */
export const NoSignedApproval = () => SetMetadata(SIGNED_APPROVAL_KEY, []);

/** How this route keeps to the caller's objects; `'none'` alone when it reaches none. */
export const ObjectScope = (kind: ObjectScopeKind, ...more: ObjectScopeKind[]) => SetMetadata(OBJECT_SCOPE_KEY, [kind, ...more]);

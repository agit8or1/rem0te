import { IsString, IsOptional, IsIn, Length, Matches, MaxLength } from 'class-validator';
import { StrictBoolean } from '../../common/strict-boolean';

/** 0.68: a computer's nickname, its description and each alias. */
export const NAME_MAX = 100;
export const DESCRIPTION_MAX = 2000;
export const ALIAS_MAX = 64;
export const ALIASES_PER_COMPUTER = 20;
/** 0.325.3 (§350): a record id (cuid and similar), a host name or OS string, a tag, a RustDesk password. */
export const ID_MAX = 64;
export const HOST_MAX = 255;
export const TAG_MAX = 64;
export const PASSWORD_MAX = 128;

export class CreateEndpointDto {
  // 0.325.3 (§350): every text field bounded, as Update's name and description already were.
  @IsString() @Length(1, NAME_MAX) name!: string;
  @IsOptional() @IsString() @MaxLength(DESCRIPTION_MAX) description?: string;
  @IsOptional() @IsString() @MaxLength(ID_MAX) customerId?: string;
  @IsOptional() @IsString() @MaxLength(ID_MAX) siteId?: string;
  @IsOptional() @IsString() @MaxLength(ID_MAX) endpointGroupId?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) hostname?: string;
  @IsOptional() @IsString() @IsIn(['windows', 'linux', 'macos', 'android', 'ios', 'other']) platform?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) osVersion?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) ipAddress?: string;
  @IsOptional() @IsString() @MaxLength(64) macAddress?: string;
  @IsOptional() @IsString() @MaxLength(128) serialNumber?: string;
  @IsOptional() @StrictBoolean() isManaged?: boolean;
  @IsOptional() @IsString() @MaxLength(32) rustdeskId?: string;
}

export class UpdateEndpointDto {
  // 0.68: the console's Rename sets these (the nickname and a short
  // description). Bounded here; the service trims and refuses a blank name.
  @IsOptional() @IsString() @Length(1, NAME_MAX) name?: string;
  @IsOptional() @IsString() @MaxLength(DESCRIPTION_MAX) description?: string;
  @IsOptional() @IsString() @MaxLength(ID_MAX) customerId?: string;
  @IsOptional() @IsString() @MaxLength(ID_MAX) siteId?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) hostname?: string;
  @IsOptional() @IsString() @MaxLength(32) platform?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) osVersion?: string;
  @IsOptional() @IsString() @MaxLength(HOST_MAX) ipAddress?: string;
  @IsOptional() @StrictBoolean() isManaged?: boolean;
  @IsOptional() @IsString() @MaxLength(DESCRIPTION_MAX * 10) aiTimeline?: string;
}

export class AddTagDto {
  @IsString() @Length(1, TAG_MAX) tag!: string;
}

/** 0.325.3 (§350): PATCH /endpoints/:id/access-mode took an unvalidated inline type. */
export class SetAccessModeDto {
  @IsIn(['ASSIGNED_USERS', 'COMPANY_WIDE']) accessMode!: 'ASSIGNED_USERS' | 'COMPANY_WIDE';
}

/** 0.325.3 (§350): PATCH /endpoints/:id/password took any JSON value; null or absent clears it. */
export class SetPasswordDto {
  @IsOptional() @IsString() @Length(1, PASSWORD_MAX) password?: string | null;
}

/** 0.325.3 (§350): POST /endpoints/trmm/link took an unvalidated inline type. */
export class TrmmLinkDto {
  @IsString() @Length(1, ID_MAX) endpointId!: string;
  @IsString() @Length(1, 128) agentId!: string;
}

export class AddAliasDto {
  @IsString() @Length(1, ALIAS_MAX) alias!: string;
  @IsOptional() @StrictBoolean() isPrimary?: boolean;
}

export class RedeemGrantDto {
  // 32 random bytes, hex — exactly what createConnectionGrant mints.
  @IsString() @Matches(/^[0-9a-f]{64}$/, { message: 'token is malformed' }) token!: string;
}

export class GrantAccessDto {
  @IsString() @MaxLength(ID_MAX) userId!: string;
  /** Optional access window and weekly schedule — see rbac/schedule.ts. */
  @IsOptional() @IsString() @MaxLength(40) startsAt?: string | null;
  @IsOptional() @IsString() @MaxLength(40) expiresAt?: string | null;
  @IsOptional() schedule?: unknown;
}

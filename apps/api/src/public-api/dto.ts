import { IsArray, IsEmail, IsIn, IsInt, IsOptional, IsString, Length, Min, Max } from 'class-validator';

/**
 * Request bodies of the public API. Exported (0.121) so
 * scripts/gen-public-openapi.mjs can read their class-validator metadata from
 * the compiled code: the OpenAPI document's request schemas are these
 * classes, not a copy of them.
 */

export class ApiCreateCompanyDto {
  @IsString() @Length(1, 128) name!: string;
  @IsOptional() @IsString() @Length(0, 64)  code?: string;
  @IsOptional() @IsEmail()                   email?: string;
  @IsOptional() @IsString() @Length(0, 32)  phone?: string;
  @IsOptional() @IsString() @Length(0, 256) address?: string;
  @IsOptional() @IsString() @Length(0, 96)  city?: string;
  @IsOptional() @IsString() @Length(0, 96)  state?: string;
  @IsOptional() @IsString() @Length(0, 96)  country?: string;
  @IsOptional() @IsString() @Length(0, 32)  postalCode?: string;
  @IsOptional() @IsString() @Length(0, 2048) notes?: string;
}

export class ApiInviteUserDto {
  @IsEmail() email!: string;
  /** Only the two business levels are assignable. */
  @IsIn(['BUSINESS_OWNER', 'BUSINESS_USER']) level!: 'BUSINESS_OWNER' | 'BUSINESS_USER';
  @IsOptional() @IsString() firstName?: string;
  @IsOptional() @IsString() lastName?: string;
  @IsOptional() @IsArray() @IsString({ each: true }) capabilities?: string[];
}

export class ApiMintEnrollmentDto {
  @IsOptional() @IsString() businessId?: string;
  @IsOptional() @IsIn(['ASSIGNED_USERS', 'COMPANY_WIDE']) accessMode?: 'ASSIGNED_USERS' | 'COMPANY_WIDE';
  @IsOptional() @IsArray() @IsString({ each: true }) assignedUserIds?: string[];
  @IsOptional() @IsIn(['windows', 'linux', 'macos']) platform?: 'windows' | 'linux' | 'macos';
  @IsOptional() @IsInt() @Min(1) @Max(30) expiresInDays?: number;
  @IsOptional() @IsString() @Length(0, 256) description?: string;
  /** 0.300 (linux.headless-add-device-option): the Linux installer's --headless (no RustDesk; §258). Linux only. Exactly true or false (§309's typed-unknown form): "true" or 1 is refused. */
  @IsOptional() @IsIn([true, false]) headless?: unknown;
  /** 0.300: the Linux installer's --worker (the signed Linux management worker; §258). 0.313: also the macOS installer's (the signed macOS worker; §314). */
  @IsOptional() @IsIn([true, false]) worker?: unknown;
}

/**
 * 0.149 (sec.api-remediation-request, §141): what a PSA may say when it asks
 * for a finding to be fixed. Both optional. The service checks them again,
 * exactly (security-center/remediation-request.ts, 0138's CHECKs): a
 * reference of letters, digits and . _ : # / -, and a note with no control
 * characters or direction overrides. Refused, never trimmed.
 */
export class ApiRemediationRequestDto {
  @IsOptional() @IsString() @Length(1, 64) externalRef?: string;
  @IsOptional() @IsString() @Length(1, 500) note?: string;
}

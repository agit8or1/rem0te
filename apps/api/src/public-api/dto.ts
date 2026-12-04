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
}

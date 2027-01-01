import { IsEmail, IsString, MinLength, MaxLength, IsOptional, Length } from 'class-validator';

/**
 * The password step (0.323, §342). `username` is the sign-in name; for
 * continuity it may also hold an existing account's email, and `email` is
 * still accepted as the same field's old name, so scripts and suites that
 * sign in by email keep working. One of the two is required; the service
 * looks the value up as a username first, then as an email.
 */
export class LoginDto {
  @IsOptional()
  @IsString()
  @Length(1, 254)
  username?: string;

  @IsOptional()
  @IsString()
  @Length(1, 254)
  email?: string;

  @IsString()
  @MinLength(1)
  password!: string;
}

export class VerifyMfaDto {
  @IsString()
  @Length(6, 16)
  code!: string;

  @IsOptional()
  @IsString()
  partialToken?: string;
}

export class RegisterDto {
  @IsEmail()
  email!: string;

  // 0.178 (§168): the rule is password-policy.ts's, applied by the service.
  @IsString()
  @MaxLength(1024)
  password!: string;

  @IsString()
  @MinLength(1)
  firstName!: string;

  @IsString()
  @MinLength(1)
  lastName!: string;
}


/**
 * PATCH /auth/profile. This was an inline type, which ValidationPipe cannot
 * see, so the body went through unvalidated — any field, any length.
 */
export class UpdateProfileDto {
  @IsOptional() @IsString() @MaxLength(100) firstName?: string;
  @IsOptional() @IsString() @MaxLength(100) lastName?: string;
  @IsOptional() @IsEmail() @MaxLength(254) email?: string;
  // 0.323 (§343): the sign-in name; changing it also needs currentPassword.
  // The rule (3–150 of letters, digits, @ . + _ -) is username.ts's.
  @IsOptional() @IsString() @MaxLength(150) username?: string;
  // Required when `email` or `username` changes: the address is where a password reset
  // goes, so changing it is a takeover step and needs more than a session.
  @IsOptional() @IsString() @MaxLength(256) currentPassword?: string;
  @IsOptional() @IsString() @MaxLength(40) phone?: string;
  @IsOptional() @IsString() @MaxLength(100) jobTitle?: string;
  @IsOptional() @IsString() @MaxLength(200) address?: string;
  @IsOptional() @IsString() @MaxLength(100) city?: string;
  @IsOptional() @IsString() @MaxLength(100) state?: string;
  @IsOptional() @IsString() @MaxLength(100) country?: string;
  @IsOptional() @IsString() @MaxLength(20) postalCode?: string;
  @IsOptional() @IsString() @MaxLength(64) timeZone?: string;
}

export class ChangePasswordDto {
  @IsString() @MinLength(1) @MaxLength(256) currentPassword!: string;
  // 0.178 (§168): the rule is the person's tenant's, applied by the service.
  @IsString() @MaxLength(1024) newPassword!: string;
}

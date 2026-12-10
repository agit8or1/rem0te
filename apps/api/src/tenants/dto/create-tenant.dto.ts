import {
  IsBoolean,
  IsEmail,
  IsHexColor,
  IsInt,
  IsOptional,
  IsString,
  IsUrl,
  Matches,
  Max,
  Min,
  MinLength,
} from 'class-validator';

export class CreateTenantDto {
  @IsString()
  @MinLength(2)
  name: string;

  @IsString()
  @Matches(/^[a-z0-9-]+$/, {
    message: 'slug must contain only lowercase letters, numbers, and hyphens',
  })
  slug: string;

  @IsOptional()
  @IsString()
  portalTitle?: string;

  @IsOptional()
  @IsUrl()
  logoUrl?: string;

  @IsOptional()
  @IsHexColor()
  accentColor?: string;

  @IsOptional()
  @IsEmail()
  supportEmail?: string;

  @IsOptional()
  @IsString()
  supportPhone?: string;

  @IsOptional()
  @IsBoolean()
  requireMfa?: boolean;

  @IsOptional()
  @IsInt()
  @Min(5)
  @Max(1440)
  sessionTimeoutMinutes?: number;

  @IsOptional()
  @IsInt()
  @Min(6)
  @Max(128)
  passwordMinLength?: number;

  @IsOptional()
  @IsString()
  @Matches(/^[a-zA-Z0-9.-]+$/, { message: 'rustdeskRelayHost must be a valid hostname' })
  rustdeskRelayHost?: string;

  @IsOptional()
  @IsString()
  @Matches(/^[A-Za-z0-9+/=]+$/, { message: 'rustdeskPublicKey must be a valid base64 string' })
  rustdeskPublicKey?: string;
}

export class UpdateTenantDto {
  @IsOptional()
  @IsString()
  @MinLength(2)
  name?: string;
}

export class UpdateBrandingDto {
  @IsOptional()
  @IsString()
  portalTitle?: string;

  @IsOptional()
  @IsString()
  logoUrl?: string;

  @IsOptional()
  @IsHexColor()
  accentColor?: string;

  @IsOptional()
  @IsEmail()
  supportEmail?: string;

  @IsOptional()
  @IsString()
  supportPhone?: string;

  @IsOptional()
  @IsString()
  footerText?: string;
}

export class UpdateSettingsDto {
  @IsOptional()
  @IsBoolean()
  requireMfa?: boolean;

  @IsOptional()
  @IsInt()
  @Min(5)
  @Max(1440)
  sessionTimeoutMinutes?: number;

  @IsOptional()
  @IsInt()
  @Min(6)
  @Max(128)
  passwordMinLength?: number;

  // 0.178 (§168): enforced on every password path (auth/password-policy.ts).
  @IsOptional()
  @IsBoolean()
  passwordRequireMixed?: boolean;

  @IsOptional()
  @IsBoolean()
  passwordRequireSpecial?: boolean;

  @IsOptional()
  @IsBoolean()
  allowPasswordReset?: boolean;

  @IsOptional()
  @IsString()
  @Matches(/^[a-zA-Z0-9.-]+$/, { message: 'rustdeskRelayHost must be a valid hostname' })
  rustdeskRelayHost?: string;

  @IsOptional()
  @IsString()
  @Matches(/^[A-Za-z0-9+/=]+$/, { message: 'rustdeskPublicKey must be a valid base64 string' })
  rustdeskPublicKey?: string;

  @IsOptional()
  @IsBoolean()
  showDownloadPage?: boolean;

  @IsOptional()
  @IsBoolean()
  allowCustomerPortal?: boolean;
}

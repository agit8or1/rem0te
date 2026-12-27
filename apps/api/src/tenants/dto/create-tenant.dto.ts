import {
  IsEmail,
  IsHexColor,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  MinLength,
  ValidateIf,
} from 'class-validator';
import { StrictBoolean } from '../../common/strict-boolean';
import { LOGO_UPLOAD_ONLY, UPLOADED_LOGO_RE } from '../logo-url';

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

  // 0.199 (§193): an uploaded logo's path only, never another site's address.
  @IsOptional()
  @ValidateIf((o: { logoUrl?: string | null }) => o.logoUrl !== null && o.logoUrl !== '')
  @Matches(UPLOADED_LOGO_RE, { message: LOGO_UPLOAD_ONLY })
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
  @StrictBoolean()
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

  // 0.199 (§193): an uploaded logo's path only, never another site's address;
  // null or '' removes the logo.
  @IsOptional()
  @ValidateIf((o: { logoUrl?: string | null }) => o.logoUrl !== null && o.logoUrl !== '')
  @Matches(UPLOADED_LOGO_RE, { message: LOGO_UPLOAD_ONLY })
  logoUrl?: string | null;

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
  @StrictBoolean()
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
  @StrictBoolean()
  passwordRequireMixed?: boolean;

  @IsOptional()
  @StrictBoolean()
  passwordRequireSpecial?: boolean;

  @IsOptional()
  @StrictBoolean()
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
  @StrictBoolean()
  showDownloadPage?: boolean;

  @IsOptional()
  @StrictBoolean()
  allowCustomerPortal?: boolean;
}

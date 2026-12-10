import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { PassportModule } from '@nestjs/passport';
import { ConfigService } from '@nestjs/config';
import { purposeKeyHex } from '../common/purpose-keys';
import { AuthService } from './auth.service';
import { AuthController } from './auth.controller';
import { JwtStrategy } from './strategies/jwt.strategy';
import { MfaModule } from '../mfa/mfa.module';
import { AuditModule } from '../audit/audit.module';
import { InviteAcceptController } from './invite-accept.controller';
import { InviteAcceptService } from './invite-accept.service';

@Module({
  imports: [
    PassportModule,
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        // 0.186 (§176, R08): the session key is derived for this purpose only.
        secret: purposeKeyHex(config.get<string>('JWT_SECRET'), 'session-jwt'),
        signOptions: { expiresIn: config.get<string>('JWT_EXPIRES_IN', '8h') as `${number}${'s'|'m'|'h'|'d'|'w'|'y'}` },
      }),
    }),
    MfaModule,
    AuditModule,
  ],
  controllers: [AuthController, InviteAcceptController],
  providers: [AuthService, JwtStrategy, InviteAcceptService],
  exports: [AuthService, JwtModule],
})
export class AuthModule {}

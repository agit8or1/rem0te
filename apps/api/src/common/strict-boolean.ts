import { applyDecorators } from '@nestjs/common';
import { Transform } from 'class-transformer';
import { IsBoolean, type ValidationOptions } from 'class-validator';

/**
 * A body field that is a JSON boolean and nothing else (0.233.7, §229).
 *
 * The global ValidationPipe runs with `transform: true` and
 * `enableImplicitConversion: true` (main.ts). For a property typed `boolean`
 * that means class-transformer calls `Boolean(value)` before any validator
 * runs, so the string "false", the string "0" and every other non-empty
 * string arrive as `true`, and `@IsBoolean()` passes them. A request meant to
 * turn a setting off could turn it on.
 *
 * class-transformer applies a property's `@Transform` after its implicit
 * conversion, and hands it the untouched source object. Reading the field
 * back from `obj` undoes the conversion, so `@IsBoolean()` sees exactly what
 * the client sent: `true` or `false` pass; a string (including "true" and
 * "false"), a number, an object or an array is refused with 400. An absent
 * field stays absent, so `@IsOptional()` and `@ValidateIf()` behave as before.
 *
 * Use it in place of `@IsBoolean()` on every body field typed `boolean`;
 * scripts/check-security-invariants.mjs §229 refuses a bare one.
 * `unit-strict-boolean.mjs` proves the order against the real pipe.
 */
export function StrictBoolean(options?: ValidationOptions): PropertyDecorator {
  return applyDecorators(
    Transform(({ obj, key }: { obj: Record<string, unknown>; key: string }) => obj[key], { toClassOnly: true }),
    IsBoolean(options),
  );
}

/**
 * Every RustDesk permission the installers write explicitly (0.191.3). The
 * definitions live in windows-script.ts, which must import nothing; this
 * module re-exports them for public.controller.ts (Linux and macOS).
 */
export { RUSTDESK_PERMISSION_KEYS, RUSTDESK_PERMISSION_TOML } from './windows-script';

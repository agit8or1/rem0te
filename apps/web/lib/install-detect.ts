/**
 * 0.172 (§162): types and words for install detection. Pure: no imports.
 * The categories and sources are the API's closed lists
 * (`install-detect/signatures.ts`), in order.
 */
export const INSTALL_CATEGORIES = ['installer', 'servicing', 'package_manager', 'remote_access'] as const;
export const INSTALL_SOURCES = ['process_snapshot', 'software_inventory', 'software_change'] as const;
export type InstallCategory = (typeof INSTALL_CATEGORIES)[number];
export type InstallSource = (typeof INSTALL_SOURCES)[number];

export const INSTALL_CATEGORY_WORDS: Record<InstallCategory, string> = {
  installer: 'Installer',
  servicing: 'Windows servicing',
  package_manager: 'Package manager',
  remote_access: 'Remote-access tool',
};
export const INSTALL_SOURCE_WORDS: Record<InstallSource, string> = {
  process_snapshot: 'running in the process snapshot',
  software_inventory: 'in the installed-software list',
  software_change: 'newly installed (change history)',
};

export interface InstallSettings {
  enabled: boolean; updatedAt: string | null; updatedById: string | null;
  method: 'signatures'; ai: false; signaturesVersion: number;
  signatures: { id: string; label: string; category: InstallCategory }[];
}
export type InstallObservations =
  | { enabled: false; signaturesVersion: number; observations: [] }
  | {
    enabled: true; signaturesVersion: number;
    evidence: { processSnapshotAt: string | null; inventoryAt: string | null; changeWindowDays: number };
    observations: { signatureId: string; label: string; category: InstallCategory; source: InstallSource; seenAt: string | null; current: boolean; suggestion: string }[];
  };

'use client';

import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import {
  ANSWER_WORDS, COLUMN_LABEL, ENFORCEMENT_COLUMNS, SESSION_MODES, SESSION_MODE_TABLE,
  type EnforcementAnswer, type SessionMode,
} from '@/lib/session-modes';

/**
 * What each way of connecting actually enforces (0.162, §153): consent,
 * view-only, ending a session already open, and blocking new ones. The rows
 * and words are lib/session-modes.ts, a byte-identical copy of the API's
 * remote-access/session-modes.ts. Display only: nothing here is a control.
 *
 * `current` marks the row a Connect on one device takes (the API's
 * connectModeFor), when the page knows it.
 */
const TONE: Record<EnforcementAnswer, 'success' | 'info' | 'warning' | 'neutral'> = {
  yes: 'success', when_online: 'info', partial: 'warning', no: 'neutral',
};

export function SessionModeTable({ current, testId = 'session-mode-table' }: { current?: SessionMode | 'none' | null; testId?: string }) {
  return (
    <ScrollRegion label="What each way of connecting enforces" className="overflow-x-auto rounded-md border" data-testid={testId}>
      <table className="w-full min-w-[44rem] text-xs">
        <caption className="sr-only">What each way of connecting enforces</caption>
        <thead className="border-b bg-muted/50 text-left">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Way of connecting</th>
            {ENFORCEMENT_COLUMNS.map((c) => <th key={c} scope="col" className="px-3 py-2 font-medium">{COLUMN_LABEL[c]}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y">
          {SESSION_MODES.map((m) => {
            const row = SESSION_MODE_TABLE[m];
            const here = current === m;
            return (
              <tr key={m} data-mode={m} data-current={here ? 'true' : undefined} className={here ? 'bg-status-info-soft' : undefined}>
                <th scope="row" className="px-3 py-2 align-top text-left font-medium">
                  {row.label}
                  {here && <span className="ml-1 font-normal text-muted-foreground">(this device)</span>}
                  <p className="mt-1 font-normal text-muted-foreground">{row.summary}</p>
                </th>
                {ENFORCEMENT_COLUMNS.map((c) => (
                  <td key={c} className="px-3 py-2 align-top" data-column={c} data-answer={row.cells[c].answer}>
                    <StatusBadge tone={TONE[row.cells[c].answer]} label={ANSWER_WORDS[row.cells[c].answer]} />
                    <p className="mt-1 text-muted-foreground">{row.cells[c].text}</p>
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

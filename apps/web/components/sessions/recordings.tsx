'use client';

import Link from 'next/link';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { formatDate } from '@/lib/utils';
import { clock, recordingBadge, type RecordingRow } from '@/lib/session-recordings';

/**
 * A session recording's state as a StatusBadge with words (0.262, §265):
 * Recording, Complete, Incomplete — <why>, Expired, Deleted. The server's
 * full sentence is the badge's title and is read by a screen reader.
 */
export function RecordingStateBadge({ state, incompleteReason, stateWords }: Pick<RecordingRow, 'state' | 'incompleteReason' | 'stateWords'>) {
  const b = recordingBadge(state, incompleteReason);
  return (
    <StatusBadge tone={b.tone} title={stateWords} data-state={state} data-testid="recording-state"
      label={<>{b.label}<span className="sr-only">. {stateWords}</span></>} />
  );
}

export function durationWords(r: Pick<RecordingRow, 'durationMs' | 'state'>) {
  if (r.durationMs != null) return clock(r.durationMs);
  return r.state === 'RECORDING' ? 'Still recording' : 'Not known';
}

/** The recordings table: the global list and a device's History tab share it. */
export function RecordingsTable({ rows, showDevice = true, showCustomer = true, label }: {
  rows: RecordingRow[];
  showDevice?: boolean;
  showCustomer?: boolean;
  label: string;
}) {
  return (
    // relative: the badge's screen-reader text is position:absolute, and without a positioned
    // ancestor it escapes this box and widens the page on a phone.
    <ScrollRegion label={label} className="relative overflow-x-auto rounded-md border">
      <table className="w-full min-w-[640px] text-sm" data-testid="recordings-table">
        <thead className="bg-muted/50 text-left text-xs text-muted-foreground">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">State</th>
            {showDevice && <th scope="col" className="px-3 py-2 font-medium">Device</th>}
            {showCustomer && <th scope="col" className="px-3 py-2 font-medium">Customer</th>}
            <th scope="col" className="px-3 py-2 font-medium">Started</th>
            <th scope="col" className="px-3 py-2 font-medium">Length</th>
            <th scope="col" className="px-3 py-2 font-medium">Segments</th>
            <th scope="col" className="px-3 py-2 font-medium">Expires</th>
            <th scope="col" className="px-3 py-2 font-medium"><span className="sr-only">Open</span></th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {rows.map((r) => (
            <tr key={r.id} data-testid="recording-row" data-id={r.id}>
              <td className="px-3 py-2"><RecordingStateBadge {...r} /></td>
              {showDevice && (
                <td className="px-3 py-2">
                  <Link href={`/endpoints/${r.endpointId}?tab=history`} className="underline-offset-2 hover:underline">{r.endpointName ?? 'A removed device'}</Link>
                </td>
              )}
              {showCustomer && <td className="px-3 py-2">{r.customerName ?? '—'}</td>}
              <td className="px-3 py-2 whitespace-nowrap">{formatDate(r.startedAt)}</td>
              <td className="px-3 py-2 whitespace-nowrap">{durationWords(r)}</td>
              <td className="px-3 py-2">{r.segments}</td>
              <td className="px-3 py-2 whitespace-nowrap">{r.state === 'EXPIRED' || r.state === 'DELETED' ? 'Gone' : formatDate(r.expiresAt)}</td>
              <td className="px-3 py-2 text-right">
                <Link href={`/sessions/recordings/${r.id}`} className="text-sm font-medium text-primary underline-offset-2 hover:underline whitespace-nowrap"
                  aria-label={`${r.playable ? 'Play the recording' : 'Details of the recording'} of ${r.endpointName ?? 'a removed device'} started ${formatDate(r.startedAt)}`}>
                  {r.playable ? 'Play' : 'Details'}
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

import { setTimeout as delay } from 'node:timers/promises';

// The fast test clock can schedule a probe during the observation. Only
// half_open is transitional. Return every other result, including errors, as is.
export async function settledProbe(read, wait = delay) {
  let sample = await read();
  for (let i = 0; i < 5 && sample?.circuit === 'half_open'; i++) {
    await wait(100);
    sample = await read();
  }
  return sample;
}

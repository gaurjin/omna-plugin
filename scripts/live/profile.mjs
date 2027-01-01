// The signed-in test Chrome profile the live tests use: OMNA_LIVE_PROFILE if set,
// else omna-test-work/live-profile next to this clone if it exists, else ~/.omna-live-profile
// (Chrome creates it on the first run).
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const beside = fileURLToPath(new URL('../../../omna-test-work/live-profile', import.meta.url));
export const PROFILE = process.env.OMNA_LIVE_PROFILE || (existsSync(beside) ? beside : join(homedir(), '.omna-live-profile'));

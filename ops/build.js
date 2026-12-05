import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

let checked = 0;
for (const group of ['policy', 'dns', 'station', 'ops', 'tests']) {
  for (const entry of readdirSync(group, { withFileTypes: true, recursive: true })) {
    if (entry.isFile() && entry.name.endsWith('.js')) {
      const checkedFile = spawnSync(process.execPath, ['--check', join(entry.parentPath, entry.name)], {
        stdio: 'inherit',
      });
      if (checkedFile.status !== 0) {
        throw checkedFile.error ?? new Error('Syntax check failed');
      }
      checked++;
    }
  }
}
console.log(`Verified ${checked} JavaScript files`);

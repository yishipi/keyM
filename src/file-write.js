import { randomUUID } from 'node:crypto';
import { link, open, rename, rm } from 'node:fs/promises';

/** Stages the complete file beside its destination and publishes it with one filesystem operation. */
export async function atomicWriteFile(path, data, { mode, overwrite = true } = {}) {
  const temp = path + '.tmp.' + randomUUID();
  const handle = await open(temp, 'wx', mode);
  try {
    try {
      await handle.writeFile(data);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (overwrite) await rename(temp, path);
    else await link(temp, path);
  } finally {
    await rm(temp, { force: true });
  }
}

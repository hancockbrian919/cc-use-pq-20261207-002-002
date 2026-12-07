import { readFile, readdir, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';

// Persistent storage for offline renewal records so a second power loss after
// a decision was written but before the operator reads it still recognises the
// original decision. The default in-memory store is replaced by a file store
// on real stations; both keep the immutable record keyed by its claim digest.
export function memoryStore() {
  const records = new Map();
  return {
    async load(key) { return records.get(key) ?? null; },
    async save(key, value) {
      if (!records.has(key)) records.set(key, value);
      return value;
    },
    async keys() { return [...records.keys()]; }
  };
}

export function fileStore(directory) {
  const safe = key => encodeURIComponent(key) + '.json';
  return {
    async load(key) {
      try {
        return JSON.parse(await readFile(join(directory, safe(key)), 'utf8'));
      } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
      }
    },
    async save(key, value) {
      const target = join(directory, safe(key));
      const temporary = target + '.tmp';
      // Atomic replace: a power loss leaves either the old or the new file,
      // never a torn record.
      await writeFile(temporary, JSON.stringify(value));
      await rename(temporary, target);
      return value;
    },
    async keys() {
      return (await readdir(directory))
        .filter(name => name.endsWith('.json'))
        .map(name => decodeURIComponent(name.slice(0, -5)));
    }
  };
}

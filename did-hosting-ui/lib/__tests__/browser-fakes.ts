/** Just enough IndexedDB and Web Locks for `session.ts` in the test runner. */

import { vi } from "vitest";

/** The databases, by name: each a flat map of key to value. */
export type Databases = Map<string, Map<string, unknown>>;

export function stubIndexedDb(databases: Databases = new Map()): Databases {
  const later = (run: () => void) => void setTimeout(run, 0);
  vi.stubGlobal("indexedDB", {
    open(name: string) {
      const req: Record<string, any> = {};
      later(() => {
        const fresh = !databases.has(name);
        if (fresh) databases.set(name, new Map());
        const records = databases.get(name)!;
        req.result = {
          objectStoreNames: { contains: () => !fresh },
          createObjectStore: () => ({}),
          close: () => {},
          transaction: () => {
            const tx: Record<string, any> = {};
            const done = (result?: unknown) => {
              later(() => tx.oncomplete?.());
              return { result };
            };
            tx.objectStore = () => ({
              get: (key: string) => done(structuredClone(records.get(key))),
              put: (value: unknown, key: string) => {
                records.set(key, structuredClone(value));
                return done(key);
              },
              delete: (key: string) => {
                records.delete(key);
                return done();
              },
            });
            return tx;
          },
        };
        if (fresh) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
    deleteDatabase(name: string) {
      databases.delete(name);
      return {};
    },
  });
  return databases;
}

/** One exclusive lock at a time per name, in the order asked for. */
export function stubLocks(): void {
  const tails = new Map<string, Promise<unknown>>();
  vi.stubGlobal("navigator", {
    locks: {
      request(name: string, ...rest: unknown[]) {
        // The options are optional; the callback comes last.
        const run = rest[rest.length - 1] as () => Promise<unknown>;
        const result = (tails.get(name) ?? Promise.resolve()).then(run);
        tails.set(
          name,
          result.catch(() => undefined),
        );
        return result;
      },
    },
  });
}

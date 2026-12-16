import { solvePow, type PowProgress, type PowSolution, type SolvePowOptions } from './pow.ts';

export type PowWorkerRequest = Omit<SolvePowOptions, 'signal' | 'onProgress'> & {
  reportProgress?: boolean;
};

export type PowWorkerResponse =
  | { ok: true; result: PowSolution }
  | { ok: false; error: string }
  | { progress: PowProgress };

if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
  self.onmessage = (event: MessageEvent<PowWorkerRequest>) => {
    try {
      const { reportProgress, ...opts } = event.data;
      const result = solvePow({
        ...opts,
        ...(reportProgress
          ? {
              onProgress: (progress: PowProgress) => {
                const msg: PowWorkerResponse = { progress };
                self.postMessage(msg);
              },
            }
          : {}),
      });
      const response: PowWorkerResponse = { ok: true, result };
      self.postMessage(response);
    } catch (err) {
      const response: PowWorkerResponse = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      self.postMessage(response);
    }
  };
}

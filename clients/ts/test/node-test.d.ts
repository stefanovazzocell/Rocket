declare module 'node:test' {
  export function describe(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
}

declare module 'node:assert/strict' {
  const assert: {
    equal<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
    notEqual(actual: unknown, expected: unknown, message?: string): void;
    deepEqual(actual: unknown, expected: unknown, message?: string): void;
    ok(value: unknown, message?: string): asserts value;
    match(value: string, regexp: RegExp, message?: string): void;
    doesNotMatch(value: string, regexp: RegExp, message?: string): void;
    throws(fn: () => unknown, error?: RegExp | Function, message?: string): void;
    rejects(fn: Promise<unknown> | (() => Promise<unknown>), error?: RegExp | Function, message?: string): Promise<void>;
  };
  export default assert;
}

declare module 'node:crypto' {
  export function generateKeyPairSync(
    type: 'rsa',
    options: { modulusLength: number; publicExponent: number },
  ): {
    publicKey: { export(opts: { format: 'jwk' }): { n?: string; e?: string } };
    privateKey: { export(opts: { format: 'jwk' }): { n?: string; e?: string; d?: string } };
  };
}

declare module 'node:fs/promises' {
  export function readFile(path: string | URL): Promise<Uint8Array>;
}

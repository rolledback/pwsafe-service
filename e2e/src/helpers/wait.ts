export const delay = (milliseconds: number) => new Promise((resolve) => setTimeout(resolve, milliseconds));

export async function waitFor<T>(
  check: () => T | Promise<T>,
  options: {
    timeout?: number;
    interval?: number;
    description?: string;
  } = {},
): Promise<NonNullable<T>> {
  const timeout = options.timeout ?? 10_000;
  const interval = options.interval ?? 100;
  const deadline = Date.now() + timeout;

  while (Date.now() < deadline) {
    const result = await check();
    if (result) {
      return result as NonNullable<T>;
    }
    await delay(interval);
  }

  throw new Error(`Timed out waiting for ${options.description ?? "condition"}`);
}

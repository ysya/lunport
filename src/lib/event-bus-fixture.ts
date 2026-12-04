import { vi } from "vitest";

/** Record commands and deliver synthetic events to the listeners registered by the test. */
export function stubEventBus({
  failListen = false,
  failUnlisten = false,
  answer,
}: { failListen?: boolean; failUnlisten?: boolean; answer?: (cmd: string) => unknown } = {}) {
  const handlers = new Map<string, (payload: unknown) => void>();
  const commands: string[] = [];
  vi.stubGlobal("window", {
    lunportReference: {
      async invoke(command: string) {
        commands.push(command);
        return answer?.(command);
      },
      async listen<T>(event: string, handler: (event: { event: string; payload: T }) => void) {
        commands.push(`listen:${event}`);
        if (failListen) throw new Error("the fixture refused the listener");
        handlers.set(event, (payload) => handler({ event, payload: payload as T }));
        return () => {
          if (failUnlisten) throw new Error("the listener is already gone");
          handlers.delete(event);
        };
      },
    },
  });
  const delivery = (event: string, payload: unknown) => {
    const handler = handlers.get(event);
    if (!handler) throw new Error(`nobody listens to ${event}`);
    return () => handler(payload);
  };
  const emit = (event: string, payload: unknown) => delivery(event, payload)();
  return { emit, delivery, commands };
}

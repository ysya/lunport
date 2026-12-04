import { afterEach, describe, expect, it, vi } from "vitest";
import { Channel, referenceInvoke, listen } from "./ipc";

afterEach(() => vi.unstubAllGlobals());

describe("React reference bridge", () => {
  it("rejects commands in a browser without fixtures", async () => {
    vi.stubGlobal("window", {});
    await expect(referenceInvoke("records_status")).rejects.toThrow("No React reference fixture is installed.");
  });

  it("passes command arguments and streams fixture events through the channel", async () => {
    vi.stubGlobal("window", {
      lunportReference: {
        async invoke(command: string, args: { output: Channel<string> }) {
          if (command !== "terminal_open") throw new Error(command);
          args.output.onmessage("fixture output");
          return { id: "fixture-session" };
        },
      },
    });
    const output = new Channel<string>();
    const received: string[] = [];
    output.onmessage = (payload) => received.push(payload);

    await expect(referenceInvoke("terminal_open", { output })).resolves.toEqual({ id: "fixture-session" });
    expect(received).toEqual(["fixture output"]);
  });

  it("rejects a subscription when there is no fixture event source", async () => {
    vi.stubGlobal("window", { lunportReference: {} });
    await expect(listen("app://desktop-actions", () => {})).rejects.toThrow("No React reference event source is installed.");
  });
});

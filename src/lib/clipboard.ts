import { writeText } from "@/lib/ipc";

/** Write text through the local reference fixture. */
export async function copyText(text: string): Promise<void> {
  await writeText(text);
}

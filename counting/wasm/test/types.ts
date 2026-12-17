// SPDX-License-Identifier: Apache-2.0
// Never run. The compiler checks that the published types can be used as intended.
import init, { makeUpload, newKey, readRound, type Answer, type Message } from "@synapticfour/encrypted-counting";
import { readOutcome, readUploads, type CountingError } from "@synapticfour/encrypted-counting/node";

export async function participant(messages: Message[], answers: Answer[]): Promise<Message> {
  await init();
  const { secret } = newKey();
  const group: string | undefined = readRound(messages).groups[0];
  return makeUpload(messages, secret, group ?? "", answers).message;
}

export function server(messages: Message[]): string {
  try {
    const counted: number = readUploads(messages).accepted.length;
    const share = readOutcome(messages).published[0]?.shares?.[0]?.[0];
    return `${counted} ${share?.kind} ${share?.percent}`;
  } catch (e) {
    return (e as CountingError).code;
  }
}

// @ts-expect-error a number is not an answer
makeUpload([], "", "", [1]);

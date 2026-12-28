// One line that carries what somebody needs to connect: the number, and the
// computer code, which says which computer the number must lead to.

export const inviteText = (number: string, code: string) => `Ajna Remote invite: ${number} ${code}`;

/** The number (ten digits) and computer code in a pasted invite. */
export function readInvite(text: string): { number: string; code: string } | null {
  const code = /(?<![a-z0-9-])[a-z2-7]{4}(?:-[a-z2-7]{4}){4}(?![a-z0-9-])/i.exec(text)?.[0];
  if (!code) return null;
  const number = text.replace(code, " ").replace(/\D/g, "");
  return number.length === 10 ? { number, code: code.toLowerCase() } : null;
}

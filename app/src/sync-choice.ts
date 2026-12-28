/** Whether the clipboard follows by itself: only once the person has switched it
 * on. The key is new, so settings from when it was on unless switched off read
 * as off. */
const KEY = "clipboard-sync-on";

export const syncWanted = (saved: Pick<Storage, "getItem">) => saved.getItem(KEY) === "1";

export function chooseSync(saved: Pick<Storage, "setItem" | "removeItem">, on: boolean) {
  if (on) saved.setItem(KEY, "1");
  else saved.removeItem(KEY);
}

// The last picture of each computer you visited, shown on its tile. Kept only
// on this computer, and only while the setting is on.

const PREFIX = "picture:";
const OFF = "pictures-off";

export const picturesOn = () => localStorage.getItem(OFF) === null;
export const pictureOf = (peer: string) => (picturesOn() ? localStorage.getItem(PREFIX + peer) : null);
export const forgetPicture = (peer: string) => localStorage.removeItem(PREFIX + peer);

export function setPictures(on: boolean) {
  if (on) return localStorage.removeItem(OFF);
  localStorage.setItem(OFF, "1");
  for (const key of Object.keys(localStorage)) if (key.startsWith(PREFIX)) localStorage.removeItem(key);
}

export function keepPicture(peer: string, screen: HTMLCanvasElement) {
  if (!peer || !picturesOn() || !screen.width) return;
  const small = document.createElement("canvas");
  small.width = 320;
  small.height = Math.round((320 * screen.height) / screen.width);
  small.getContext("2d")!.drawImage(screen, 0, 0, small.width, small.height);
  try {
    localStorage.setItem(PREFIX + peer, small.toDataURL("image/jpeg", 0.7));
  } catch {
    // Storage is full: the tile just has no picture.
  }
}

// Records the remote screen, as shown, to a file.
import { invoke } from "@tauri-apps/api/core";

let recorder: MediaRecorder | null = null;
/** Pieces must be written in order. */
let writing = Promise.resolve();

export const recording = () => recorder !== null;

export async function startRecording(canvas: HTMLCanvasElement, failed: (message: string) => void) {
  // Asked first, so that no empty file is left behind.
  if (!("MediaRecorder" in window) || !MediaRecorder.isTypeSupported("video/mp4"))
    throw "This system cannot record to MP4.";
  const path = await invoke<string>("start_recording");
  const next = new MediaRecorder(canvas.captureStream(30), { mimeType: "video/mp4" });
  next.ondataavailable = (e) => {
    if (!e.data.size) return;
    writing = writing
      .then(async () => void (await invoke("append_recording", new Uint8Array(await e.data.arrayBuffer()))))
      .catch((error) => failed(String(error)));
  };
  next.start(1000);
  recorder = next;
  return path;
}

export function stopRecording() {
  if (recorder && recorder.state !== "inactive") recorder.stop();
  recorder = null;
}

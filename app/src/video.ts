// Draws incoming pictures: JPEG directly, H.264 through the system's decoder.

const KEYFRAME = 1;
const H264 = 2;

let decoder: VideoDecoder | null = null;
let timestamp = 0;
let busy = false;
/** The newest picture that arrived while another was being decoded. */
let waiting: ArrayBuffer | null = null;
/** Counts resets, so that nothing from before one is painted after it. */
let generation = 0;
let onBroken: () => void = () => {};
let painted: () => void = () => {};

export function setupVideo(broken: () => void, frame: () => void) {
  onBroken = broken;
  painted = frame;
}

/** Whether this web view can decode what the other computer sends. */
export async function canDecode() {
  if (!("VideoDecoder" in window)) return false;
  const support = await VideoDecoder.isConfigSupported({ codec: "avc1.4d001f", optimizeForLatency: true });
  return !!support.supported;
}

export function resetVideo() {
  generation++;
  waiting = null;
  closeDecoder();
}

function closeDecoder() {
  if (decoder && decoder.state !== "closed") decoder.close();
  decoder = null;
}

function paint(source: CanvasImageSource, width: number, height: number) {
  const canvas = document.getElementById("screen") as HTMLCanvasElement;
  if (canvas.width !== width) canvas.width = width;
  if (canvas.height !== height) canvas.height = height;
  canvas.getContext("2d")!.drawImage(source, 0, 0);
  painted();
}

/** The `avc1.PPCCLL` name, read from the sequence parameter set of a key frame. */
function codecName(data: Uint8Array) {
  for (let i = 0; i + 7 < data.length; i++) {
    if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1 && (data[i + 3] & 0x1f) === 7) {
      return "avc1." + [4, 5, 6].map((n) => data[i + n].toString(16).padStart(2, "0")).join("");
    }
  }
  return null;
}

function decode(data: Uint8Array, key: boolean) {
  if (key) {
    const codec = codecName(data);
    if (!codec) return;
    closeDecoder();
    decoder = new VideoDecoder({
      output: (frame) => {
        paint(frame, frame.displayWidth, frame.displayHeight);
        frame.close();
      },
      error: () => {
        closeDecoder();
        onBroken();
      },
    });
    decoder.configure({ codec, optimizeForLatency: true });
  }
  // Deltas are useless without the key frame they build on.
  if (decoder?.state !== "configured") return;
  timestamp += 33_333;
  decoder.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp, data }));
}

/** One message from the host: 13 bytes of header, then the picture. */
export async function draw(message: ArrayBuffer) {
  const view = new DataView(message);
  const width = view.getUint16(8);
  const height = view.getUint16(10);
  const flags = view.getUint8(12);
  if (flags & H264) {
    waiting = null; // older than the video that follows it
    return decode(new Uint8Array(message, 13), !!(flags & KEYFRAME));
  }
  // Whole pictures in between can be skipped, but never the newest: a still
  // screen sends nothing more.
  if (busy) return void (waiting = message);
  busy = true;
  const from = generation;
  try {
    closeDecoder();
    const bitmap = await createImageBitmap(new Blob([message.slice(13)], { type: "image/jpeg" }));
    if (from === generation) paint(bitmap, width, height);
    bitmap.close();
  } finally {
    busy = false;
    const next = waiting;
    waiting = null;
    if (next) await draw(next);
  }
}

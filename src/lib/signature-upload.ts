// A signer can upload a picture of their handwritten signature instead of
// drawing it. The picture is turned, in the browser, into the same kind of
// image a drawn signature is: a PNG with a transparent background, cropped to
// the ink, small enough to be accepted (MAX_DRAWN_SIGNATURE_BYTES). The server
// then stores and stamps it exactly as it does a drawn one.

export const ACCEPTED_SIGNATURE_UPLOAD_TYPES = [
  "image/png",
  "image/jpeg",
  "image/webp",
] as const;

/** Larger files are refused before they are decoded. */
export const MAX_SIGNATURE_UPLOAD_FILE_BYTES = 10 * 1024 * 1024;

const MAX_OUTPUT_WIDTH = 1200;
const MAX_OUTPUT_HEIGHT = 400;
const CROP_PADDING = 8;

// Pixels at least this light are paper and become fully transparent; pixels
// between the two thresholds fade, so the ink keeps a smooth edge.
const PAPER_LUMINANCE = 225;
const INK_LUMINANCE = 160;
const VISIBLE_ALPHA = 24;

export class SignatureUploadError extends Error {}

export type PixelBounds = {
  height: number;
  width: number;
  x: number;
  y: number;
};

/**
 * Makes light (paper) pixels of RGBA data transparent, in place, and returns
 * the box around what is left: the ink. Null when nothing is left.
 */
export function removePaperBackground(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): PixelBounds | null {
  let minX = width;
  let minY = height;
  let maxX = -1;
  let maxY = -1;

  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const offset = (y * width + x) * 4;
      const luminance =
        0.2126 * data[offset] +
        0.7152 * data[offset + 1] +
        0.0722 * data[offset + 2];
      let alpha = data[offset + 3];

      if (luminance >= PAPER_LUMINANCE) {
        alpha = 0;
      } else if (luminance > INK_LUMINANCE) {
        alpha = Math.round(
          (alpha * (PAPER_LUMINANCE - luminance)) /
            (PAPER_LUMINANCE - INK_LUMINANCE),
        );
      }

      data[offset + 3] = alpha;

      if (alpha >= VISIBLE_ALPHA) {
        if (x < minX) minX = x;
        if (y < minY) minY = y;
        if (x > maxX) maxX = x;
        if (y > maxY) maxY = y;
      }
    }
  }

  if (maxX < 0) {
    return null;
  }

  return {
    height: maxY - minY + 1,
    width: maxX - minX + 1,
    x: minX,
    y: minY,
  };
}

function base64ByteLength(dataUrl: string) {
  const body = dataUrl.slice(dataUrl.indexOf(",") + 1);
  const padding = body.endsWith("==") ? 2 : body.endsWith("=") ? 1 : 0;

  return Math.floor((body.length * 3) / 4) - padding;
}

async function loadImage(file: File) {
  const url = URL.createObjectURL(file);

  try {
    const image = new window.Image();

    image.decoding = "async";
    image.src = url;
    await image.decode();

    return image;
  } catch {
    throw new SignatureUploadError(
      "That file could not be read as an image. Try a PNG or JPEG.",
    );
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Turns an uploaded image into a PNG data URL ready to submit as a signature.
 * Browser only.
 */
export async function prepareUploadedSignature(
  file: File,
  maxBytes: number,
): Promise<string> {
  if (
    !(ACCEPTED_SIGNATURE_UPLOAD_TYPES as readonly string[]).includes(file.type)
  ) {
    throw new SignatureUploadError("Upload a PNG, JPEG or WebP image.");
  }

  if (file.size > MAX_SIGNATURE_UPLOAD_FILE_BYTES) {
    throw new SignatureUploadError("That image is too large (10 MB at most).");
  }

  const image = await loadImage(file);
  const sourceWidth = image.naturalWidth;
  const sourceHeight = image.naturalHeight;

  if (!sourceWidth || !sourceHeight) {
    throw new SignatureUploadError("That image is empty.");
  }

  // Work at a bounded size: a phone photo can be 4000px wide.
  const workScale = Math.min(1, 2000 / Math.max(sourceWidth, sourceHeight));
  const workWidth = Math.max(1, Math.round(sourceWidth * workScale));
  const workHeight = Math.max(1, Math.round(sourceHeight * workScale));
  const work = document.createElement("canvas");

  work.width = workWidth;
  work.height = workHeight;
  const workContext = work.getContext("2d", { willReadFrequently: true });

  if (!workContext) {
    throw new SignatureUploadError("Your browser could not process the image.");
  }

  workContext.drawImage(image, 0, 0, workWidth, workHeight);
  const pixels = workContext.getImageData(0, 0, workWidth, workHeight);
  const bounds = removePaperBackground(pixels.data, workWidth, workHeight);

  if (!bounds) {
    throw new SignatureUploadError(
      "No signature was found in that image. Use dark ink on a light background.",
    );
  }

  workContext.putImageData(pixels, 0, 0);

  const crop = {
    height: Math.min(workHeight, bounds.height + CROP_PADDING * 2),
    width: Math.min(workWidth, bounds.width + CROP_PADDING * 2),
    x: Math.max(0, bounds.x - CROP_PADDING),
    y: Math.max(0, bounds.y - CROP_PADDING),
  };
  let scale = Math.min(
    1,
    MAX_OUTPUT_WIDTH / crop.width,
    MAX_OUTPUT_HEIGHT / crop.height,
  );

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const output = document.createElement("canvas");

    output.width = Math.max(1, Math.round(crop.width * scale));
    output.height = Math.max(1, Math.round(crop.height * scale));
    const outputContext = output.getContext("2d");

    if (!outputContext) {
      break;
    }

    outputContext.imageSmoothingQuality = "high";
    outputContext.drawImage(
      work,
      crop.x,
      crop.y,
      crop.width,
      crop.height,
      0,
      0,
      output.width,
      output.height,
    );
    const dataUrl = output.toDataURL("image/png");

    if (base64ByteLength(dataUrl) <= maxBytes) {
      return dataUrl;
    }

    scale *= 0.75;
  }

  throw new SignatureUploadError(
    "That image is too detailed to use. Try a tighter crop of just the signature.",
  );
}

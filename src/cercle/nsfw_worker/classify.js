"use strict";
/**
 * Line-oriented classifier. One JSON in, one JSON out.
 * Model: nsfwjs MobileNetV2 (MIT). Does not detect minors vs adults.
 */
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const tf = require("@tensorflow/tfjs-node");
const nsfw = require("nsfwjs");

const MODEL_DIR = path.join(__dirname, "models", "mobilenet_v2");

function scoresFrom(preds) {
  const out = { Drawing: 0, Hentai: 0, Neutral: 0, Porn: 0, Sexy: 0 };
  for (const p of preds) {
    if (p.className in out) out[p.className] = p.probability;
  }
  return out;
}

async function main() {
  const model = await nsfw.load("file://" + MODEL_DIR + "/", { size: 224 });
  process.stdout.write(JSON.stringify({ ready: true }) + "\n");
  const rl = readline.createInterface({ input: process.stdin });
  for await (const line of rl) {
    if (!line.trim()) continue;
    try {
      const req = JSON.parse(line);
      const buf = fs.readFileSync(req.path);
      const img = tf.node.decodeImage(buf, 3);
      const preds = await model.classify(img, 5);
      img.dispose();
      process.stdout.write(JSON.stringify({ ok: true, scores: scoresFrom(preds) }) + "\n");
    } catch (e) {
      process.stdout.write(
        JSON.stringify({ ok: false, error: String(e && e.message ? e.message : e) }) + "\n"
      );
    }
  }
}

main().catch((e) => {
  process.stderr.write(String(e) + "\n");
  process.exit(1);
});

async function sha256Bytes(input) {
  const bytes = new TextEncoder().encode(input);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function xorArrays(left, right) {
  const out = new Uint8Array(left.length);
  for (let index = 0; index < left.length; index += 1) {
    out[index] = left[index] ^ right[index];
  }
  return out;
}

async function buildKeystream(secret, nonceBytes, length) {
  const chunks = [];
  let total = 0;
  let counter = 0;
  while (total < length) {
    const counterBytes = new Uint8Array([0, 0, 0, counter]);
    const secretBytes = await sha256Bytes(secret);
    const merged = new Uint8Array(secretBytes.length + nonceBytes.length + counterBytes.length);
    merged.set(secretBytes, 0);
    merged.set(nonceBytes, secretBytes.length);
    merged.set(counterBytes, secretBytes.length + nonceBytes.length);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", merged));
    chunks.push(digest);
    total += digest.length;
    counter += 1;
  }
  const keystream = new Uint8Array(length);
  let offset = 0;
  chunks.forEach((chunk) => {
    keystream.set(chunk.slice(0, Math.min(chunk.length, length - offset)), offset);
    offset += Math.min(chunk.length, length - offset);
  });
  return keystream;
}

export async function sealJson(payload, secret) {
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const keystream = await buildKeystream(secret, nonce, payloadBytes.length);
  const ciphertext = xorArrays(payloadBytes, keystream);
  return {
    algorithm: "GUARDAXIS-SHA256-STREAM-V1",
    nonce: btoa(String.fromCharCode(...nonce)),
    ciphertext: btoa(String.fromCharCode(...ciphertext))
  };
}

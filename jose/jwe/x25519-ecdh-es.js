const jose = require("jose");
const crypto = require("crypto");

async function genJWERSAOAEPAES256GCM() {
  const pair = crypto.generateKeyPairSync("rsa", {
    modulusLength: 3072,
  });

  const encoded = new TextEncoder().encode(
    "The true sign of intelligence is not knowledge but imagination.",
  );

  const jwe = await new jose.CompactEncrypt(encoded)
    .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" })
    .encrypt(pair.publicKey);

  console.log(jwe);

  const decrypt = await jose.compactDecrypt(jwe, pair.privateKey);

  console.log(decrypt);
}

async function genJWEX25519AES256GCM() {
  const pair = crypto.generateKeyPairSync("x25519", {});

  const encoded = new TextEncoder().encode(
    "The true sign of intelligence is not knowledge but imagination.",
  );

  const jwe = await new jose.CompactEncrypt(encoded)
    .setProtectedHeader({
      alg: "ECDH-ES+A128KW",
      enc: "A256GCM",
    })
    .encrypt(pair.publicKey);

  console.log(jwe);

  const decrypt = await jose.compactDecrypt(jwe, pair.privateKey);

  console.log(decrypt);
}

genJWEX25519AES256GCM();

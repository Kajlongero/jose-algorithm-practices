const crypto = require("crypto");
const jose = require("jose");

function generateECHDKeyPair() {
  const pair = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });

  return pair;
}

function toBase64URL(buf) {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

async function sendMessage() {
  const josePair = generateECHDKeyPair();

  const jwe = await new jose.FlattenedEncrypt(new TextEncoder().encode("IDK"))
    .setProtectedHeader({ alg: "ECDH-ES+A128KW", enc: "A128GCM" })
    .encrypt(josePair.publicKey);

  const compact = [
    jwe.protected,
    jwe.encrypted_key,
    jwe.iv,
    jwe.ciphertext,
    jwe.tag,
  ].join(".");

  const decrypt = await jose.compactDecrypt(compact, josePair.privateKey);

  console.log(decrypt);
}

async function jwsEllypticCurve() {
  const josePair = generateECHDKeyPair();

  const jws = await new jose.SignJWT({ jti: "1212121212121412" })
    .setProtectedHeader({ alg: "ES256" })
    .sign(josePair.privateKey);

  console.log(jws);
}

async function jweKeyAgreementDirect() {
  const josePair = generateECHDKeyPair();

  const jwe = await new jose.FlattenedEncrypt(new TextEncoder().encode("XD"))
    .setProtectedHeader({ alg: "ECDH-ES", enc: "A128GCM" })
    .encrypt(josePair.publicKey);

  const compact = [jwe.protected, "", jwe.iv, jwe.ciphertext, jwe.tag].join(
    ".",
  );

  const decrypt = await jose.compactDecrypt(compact, josePair.privateKey);

  console.log(decrypt);
}

async function jweWithRSA() {
  const josePair = await jose.generateKeyPair("RSA-OAEP-256", {
    modulusLength: 2048,
  });

  const jwe = await new jose.FlattenedEncrypt(new TextEncoder().encode("XD"))
    .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A128GCM" })
    .encrypt(josePair.publicKey);

  console.log(jwe);

  const compact = [
    jwe.protected,
    jwe.encrypted_key,
    jwe.iv,
    jwe.ciphertext,
    jwe.tag,
  ].join(".");

  console.log(compact);

  const decrypt = await jose.compactDecrypt(compact, josePair.privateKey);

  console.log(decrypt);
}
jweWithRSA();

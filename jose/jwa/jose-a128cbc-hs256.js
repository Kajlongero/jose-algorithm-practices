// this also works with a192cbc-hs384 and a256cbc-hs512

const jose = require("jose");
const crypto = require("crypto");

async function makeA128CBCHS256() {
  const secretKey = crypto.getRandomValues(new Uint8Array(32));

  const payload = new TextEncoder().encode(
    JSON.stringify({
      sid: "12345678-12345678-12345678-12345678-12345678-12345678",
    }),
  );

  const jwe = await new jose.CompactEncrypt(payload)
    .setProtectedHeader({
      alg: "dir",
      enc: "A128CBC-HS256",
      mtid: "xdxdxdxdxdxdxdxd",
    })
    .encrypt(secretKey);

  return {
    jwe,
    secretKey,
  };
}

async function decryptA128CBCHS256(key, jwe) {
  const decrypt = await jose.compactDecrypt(jwe, key, {
    keyManagementAlgorithms: ["dir"],
    contentEncryptionAlgorithms: ["A128CBC-HS256"],
  });

  console.log(decrypt);
}

async function stoleToken(jwe) {
  console.log(jwe);

  const parts = jwe.split(".");
  const headerB64 = parts[0];

  const header = JSON.parse(Buffer.from(headerB64, "base64url").toString());
  console.log("Header Original:", header);

  header.mtid = "xdxdxdxdxdxdxdx0"; // Cambiamos la última 'd' por un '0'
  console.log("Header Manipulado:", header);

  const corruptedHeaderB64 = Buffer.from(JSON.stringify(header)).toString(
    "base64url",
  );
  const corruptedJwe = [
    corruptedHeaderB64,
    parts[1],
    parts[2],
    parts[3],
    parts[4],
  ].join(".");

  return corruptedJwe;
}

makeA128CBCHS256().then(async ({ secretKey, jwe }) => {
  const stole = await stoleToken(jwe);

  console.log(stole);

  decryptA128CBCHS256(secretKey, stole).catch((err) => {
    console.error("¡BUM! Alerta de seguridad detectada:");
    console.error(err.message);
  });
});

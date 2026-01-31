const jose = require("jose");
const crypto = require("crypto");

function makeNISTPair() {
  return crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
}

function makeBernsteinPair() {
  return crypto.generateKeyPairSync("x25519", {});
}

async function JWEJSONSerialization() {
  const juan = makeNISTPair();
  const carlos = makeBernsteinPair();

  const ciphertext = new TextEncoder().encode("Random Data");

  const jweSerialization = await new jose.GeneralEncrypt(ciphertext)
    .setProtectedHeader({ enc: "A128GCM" })
    .addRecipient(juan.publicKey)
    .setUnprotectedHeader({
      alg: "ECDH-ES+A128KW",
      kid: "juan-kid-1",
    })
    .done()
    .addRecipient(carlos.publicKey)
    .setUnprotectedHeader({ alg: "ECDH-ES+A128KW", kid: "carlos-kid-1" })
    .encrypt();

  const readAsCarlos = await jose.generalDecrypt(
    jweSerialization,
    carlos.privateKey,
    {
      keyManagementAlgorithms: ["ECDH-ES+A128KW"],
      contentEncryptionAlgorithms: ["A128GCM"],
    },
  );

  const readAsJuan = await jose.generalDecrypt(
    jweSerialization,
    juan.privateKey,
    {
      keyManagementAlgorithms: ["ECDH-ES+A128KW"],
      contentEncryptionAlgorithms: ["A128GCM"],
    },
  );

  console.log({ readAsCarlos, readAsJuan });
}

JWEJSONSerialization();

const crypto = require("crypto");

const jose = require("jose");

const generateThumbprint = async () => {
  const keys = crypto.generateKeyPairSync("ed25519", {});

  const getComponents = await jose.exportJWK(keys.publicKey);

  const pkcs8 = await jose.exportPKCS8(keys.privateKey);
  const spki = await jose.exportSPKI(keys.publicKey);

  const thumbprint = await jose.calculateJwkThumbprint(getComponents, "sha256");

  console.log({ keys, getComponents, pkcs8, spki, thumbprint });
};

generateThumbprint();

const jose = require("jose");
const crypto = require("crypto");

const makeA128GCMJWE = async () => {
  const key = crypto.getRandomValues(new Uint8Array(16));

  const payload = new TextEncoder().encode(
    JSON.stringify({
      sid: "12345678-12345678-12345678-12345678-12345678-12345678",
    }),
  );

  const jwe = await new jose.CompactEncrypt(payload)
    .setProtectedHeader({ iam: "idk", alg: "dir", enc: "A128GCM" })
    .encrypt(key);

  console.log(jwe);

  const decrypt = await jose.compactDecrypt(jwe, key, {
    keyManagementAlgorithms: ["dir"],
    contentEncryptionAlgorithms: ["A128GCM"],
  });

  console.log(decrypt);

  return {
    key,
    jwe,
  };
};

makeA128GCMJWE();

'3OXO0S70QwGEyoavOomX9Q'
"NmrSSZL7q2N4Wait"
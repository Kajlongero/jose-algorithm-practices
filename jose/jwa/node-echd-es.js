const crypto = require("crypto");

class Person {
  constructor() {
    this.publicKey = null;
    this.privateKey = null;

    this.setKeys();
  }

  generateECHDKeyPair() {
    const pair = crypto.generateKeyPairSync("ec", {
      namedCurve: "P-256",
    });

    return pair;
  }

  getZ(pub, priv) {
    const Z = crypto.diffieHellman({
      publicKey: pub,
      privateKey: priv,
    });

    return Z;
  }

  getKDF(Z) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(1);

    const bufAlgID = Buffer.from("A128GCM");

    const bufAlgBytes = Buffer.alloc(4);
    bufAlgBytes.writeUInt32BE(7);

    const bytesApu = Buffer.alloc(4);
    const bytesApv = Buffer.alloc(4);

    const bytesSuppPubInfo = Buffer.alloc(4);
    bytesSuppPubInfo.writeUInt32BE(128);

    const inputKDF = Buffer.concat([
      counter,
      Z,
      bufAlgBytes,
      bufAlgID,
      bytesApu,
      bytesApv,
      bytesSuppPubInfo,
    ]);

    return crypto.createHash("sha256").update(inputKDF).digest();
  }

  setKeys() {
    const { publicKey, privateKey } = this.generateECHDKeyPair();

    this.publicKey = publicKey;
    this.privateKey = privateKey;
  }

  prepareMessage(recipientPubKey) {
    const ephemeral = this.generateECHDKeyPair();
    const z = this.getZ(recipientPubKey, ephemeral.privateKey);
    const cek = this.getKDF(z);

    return {
      cek,
      epk: ephemeral.publicKey,
    };
  }

  receiveMessage(ephemeralPubKey) {
    const z = this.getZ(ephemeralPubKey, this.privateKey);
    const cek = this.getKDF(z);

    return cek;
  }

  sendPublicKey() {
    return this.publicKey;
  }

  getAnotherPersonPublicKey(instance) {
    return instance.sendPublicKey();
  }
}

function manageJwe() {
  const carlos = new Person();
  const jose = new Person();

  const paraJose = carlos.prepareMessage(jose.publicKey);
  const cekJose = jose.receiveMessage(paraJose.epk);

  console.log({ carlos: paraJose.cek, jose: cekJose });
}

function toBase64URL(buf) {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

manageJwe();

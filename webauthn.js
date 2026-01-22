const supportedAlgorithms = {
  es256: -7,
  rs256: -257,
  eddsa: -8,
};

let rawId = null;
const publicKey = {
  attestation: "direct",
  authenticatorSelection: {
    // authenticatorAttachment: "cross-platform",
    // residentKey: "required",
    requireResidentKey: false,
    userVerification: "discouraged",
  },
  challenge: new Uint8Array(32),
  rp: {
    name: "Example CORP",
    id: window.location.hostname,
  },
  user: {
    displayName: "Alice von Wunderland",
    id: new Uint8Array(16),
    name: "alice@example.com",
  },
  pubKeyCredParams: [
    {
      alg: supportedAlgorithms.es256,
      type: "public-key",
    },
    {
      alg: supportedAlgorithms.eddsa,
      type: "public-key",
    },
    {
      alg: supportedAlgorithms.rs256,
      type: "public-key",
    },
  ],
  extensions: {
    // hmacCreateSecret: true,
  },
};
self.crypto.getRandomValues(publicKey.challenge);
self.crypto.getRandomValues(publicKey.user.id);

document.getElementById("rp_id").value = window.location.hostname;
document.getElementById("client_data_hash").value = arrayToBase64(
  publicKey.challenge,
);
document.getElementById("user_id").value = arrayToBase64(publicKey.user.id);

// Convert ArrayBuffer to base64url encoded string
function arrayToBase64(buffer) {
  let binary = "";
  let bytes = new Uint8Array(buffer);
  let len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary);
}

const supportedAlgorithmsByValue = function (value) {
  return Object.keys(supportedAlgorithms)
    .filter((key) => key !== "byValue")
    .find((key) => supportedAlgorithms[key] === value);
};

function register() {
  console.log(publicKey);
  navigator.credentials
    .create({ publicKey })
    .then((newCredentialInfo) => {
      console.log(newCredentialInfo);
      rawId = newCredentialInfo.rawId;
      console.log(rawId, newCredentialInfo.response.id);
      console.log(newCredentialInfo.response.getAuthenticatorData());
      const attestationObject = CBOR.decode(
        newCredentialInfo.response.attestationObject,
      );
      console.log(attestationObject);
      console.log(arrayToBase64(newCredentialInfo.response.attestationObject));
      const fidoKey = newCredentialInfo.response.getPublicKey();
      console.log("Public key: " + arrayToBase64(fidoKey));
      document.getElementById("public_key").value =
        "-----BEGIN PUBLIC KEY-----\n" +
        arrayToBase64(fidoKey) +
        "\n" +
        "-----END PUBLIC KEY-----";
      let hmacSalt = new Uint8Array(32);
      self.crypto.getRandomValues(hmacSalt);
      document.getElementById("assert_param").value =
        arrayToBase64(publicKey.challenge) +
        "\n" +
        window.location.hostname +
        "\n" +
        arrayToBase64(newCredentialInfo.rawId);
    })
    .catch((err) => {
      console.error(err);
    });
}

const _appendBuffer = (buffer1, buffer2) => {
  const tmp = new Uint8Array(buffer1.byteLength + buffer2.byteLength);
  tmp.set(new Uint8Array(buffer1), 0);
  tmp.set(new Uint8Array(buffer2), buffer1.byteLength);
  return tmp.buffer;
};

function login() {
  if (!rawId) {
    console.err("You need to register your key before logging in!");
  }

  const allowCredentials = [
    {
      type: "public-key",
      id: rawId,
    },
  ];

  const publicKey2 = {
    challenge: publicKey.challenge,
    rpId: publicKey.rp.id,
    allowCredentials,
    userVerification: "discouraged",
  };

  navigator.credentials
    .get({ publicKey: publicKey2 })
    .then(async (loginInfo) => {
      console.log(loginInfo);
      // const jsonUrl = Uint8Array.fromBase64(loginInfo.response.clientDataJSON, {
      //    alphabet: 'base64url',
      //    omitPadding: true,
      // })
      // console.log(JSON.parse(new TextDecoder().decode(jsonUrl)));
      console.log(
        JSON.parse(new TextDecoder().decode(loginInfo.response.clientDataJSON)),
      );
      console.log(loginInfo.response.authenticatorData);
      console.log(
        CBOR.encode(new Uint8Array(loginInfo.response.authenticatorData)),
      );
      console.log(
        arrayToBase64(
          CBOR.encode(new Uint8Array(loginInfo.response.authenticatorData)),
        ),
      );
      const jsonHash = await crypto.subtle.digest(
        "SHA-256",
        loginInfo.response.clientDataJSON,
      );
      const combineData = _appendBuffer(
        loginInfo.response.authenticatorData,
        jsonHash,
      );
      const combineDataU = new Uint8Array(combineData);
      document.getElementById("register_value").value =
        // arrayToBase64(publicKey.challenge) +
        // "\n" +
        arrayToBase64(loginInfo.response.clientDataJSON) +
        "\n" +
        window.location.hostname +
        "\n" +
        arrayToBase64(
          CBOR.encode(new Uint8Array(loginInfo.response.authenticatorData)),
        ) +
        "\n" +
        // arrayToBase64(CBOR.encode(combineDataU)) +
        // "\n" +
        arrayToBase64(loginInfo.response.signature);
    })
    .catch((err) => {
      console.error(err);
    });
}

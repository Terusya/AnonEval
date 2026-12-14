const protocolLabel = new globalThis.TextEncoder().encode('AnonEval Secure Channel v1\0');
const recordLabel = new globalThis.TextEncoder().encode('AnonEval record v1\0');
const encoder = new globalThis.TextEncoder();
const decoder = new globalThis.TextDecoder();
const cookieStorageKey = 'anon-eval-survey-session';
const cookieExpiryKey = 'anon-eval-survey-session-expiry';
const pinnedServerKey = import.meta.env.VITE_CHANNEL_SERVER_PUBLIC_KEY;

let channelPromise;
let requestQueue = Promise.resolve();

function concatBytes(...values) {
  const result = new Uint8Array(values.reduce((length, value) => length + value.length, 0));
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

function toBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return globalThis.btoa(binary);
}

function fromBase64(value) {
  const binary = globalThis.atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function sha256(value) {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', value));
}

function sequenceBytes(sequence) {
  const bytes = new Uint8Array(8);
  new globalThis.DataView(bytes.buffer).setBigUint64(0, sequence, false);
  return bytes;
}

function recordNonce(baseIv, sequence) {
  const nonce = new Uint8Array(baseIv);
  const encodedSequence = sequenceBytes(sequence);
  const nonceView = new globalThis.DataView(nonce.buffer);
  const sequenceView = new globalThis.DataView(encodedSequence.buffer);
  for (let index = 0; index < 8; index += 1) {
    const offset = index + 4;
    nonceView.setUint8(offset, nonceView.getUint8(offset) ^ sequenceView.getUint8(index));
  }
  return nonce;
}

function recordAad(direction, sequence) {
  return concatBytes(
    recordLabel,
    encoder.encode(`${direction}\0`),
    sequenceBytes(sequence),
  );
}

async function deriveKeys(privateKey, serverPublicBytes, clientNonce, serverNonce, transcript) {
  const serverPublicKey = await globalThis.crypto.subtle.importKey(
    'raw',
    serverPublicBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedSecret = new Uint8Array(await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: serverPublicKey },
    privateKey,
    256,
  ));
  const hkdfKey = await globalThis.crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveBits']);
  const material = new Uint8Array(await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: concatBytes(clientNonce, serverNonce),
      info: concatBytes(protocolLabel, await sha256(transcript)),
    },
    hkdfKey,
    152 * 8,
  ));
  return {
    clientToServerKey: await globalThis.crypto.subtle.importKey(
      'raw', material.slice(0, 32), 'AES-GCM', false, ['encrypt'],
    ),
    serverToClientKey: await globalThis.crypto.subtle.importKey(
      'raw', material.slice(32, 64), 'AES-GCM', false, ['decrypt'],
    ),
    clientToServerIv: material.slice(64, 76),
    serverToClientIv: material.slice(76, 88),
    clientFinishedKey: await globalThis.crypto.subtle.importKey(
      'raw', material.slice(88, 120), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
    ),
    serverFinishedKey: await globalThis.crypto.subtle.importKey(
      'raw', material.slice(120, 152), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'],
    ),
  };
}

async function postJson(path, payload) {
  const response = await globalThis.fetch(path, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const error = new Error(`Secure channel transport failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return response;
}

async function establishChannel() {
  if (!globalThis.crypto?.subtle || !pinnedServerKey) {
    throw new Error('Secure channel is unavailable: Web Crypto or the pinned server key is missing');
  }

  const ephemeral = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const clientPublicKey = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('raw', ephemeral.publicKey),
  );
  const clientNonce = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const helloResponse = await postJson('/secure/handshake', {
    client_public_key: toBase64(clientPublicKey),
    client_nonce: toBase64(clientNonce),
  });
  const hello = await helloResponse.json();
  const serverNonce = fromBase64(hello.server_nonce);
  const serverPublicKey = fromBase64(hello.server_public_key);
  const signature = fromBase64(hello.signature);
  const transcript = concatBytes(
    protocolLabel,
    new Uint8Array([0, clientPublicKey.length]),
    clientPublicKey,
    clientNonce,
    serverNonce,
    serverPublicKey,
  );
  const pinnedKey = await globalThis.crypto.subtle.importKey(
    'raw',
    fromBase64(pinnedServerKey),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const signatureValid = await globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pinnedKey,
    signature,
    transcript,
  );
  if (!signatureValid) {
    throw new Error('Secure channel rejected: server identity signature is invalid');
  }

  const keys = await deriveKeys(
    ephemeral.privateKey, serverPublicKey, clientNonce, serverNonce, transcript,
  );
  const handshakeTranscript = concatBytes(transcript, signature);
  const finishedValid = await globalThis.crypto.subtle.verify(
    'HMAC',
    keys.serverFinishedKey,
    fromBase64(hello.finished),
    concatBytes(handshakeTranscript, encoder.encode('\0server finished')),
  );
  if (!finishedValid) {
    throw new Error('Secure channel rejected: server Finished verification failed');
  }
  const clientFinished = new Uint8Array(await globalThis.crypto.subtle.sign(
    'HMAC',
    keys.clientFinishedKey,
    concatBytes(handshakeTranscript, encoder.encode('\0client finished')),
  ));
  await postJson('/secure/finish', {
    session_id: hello.session_id,
    finished: toBase64(clientFinished),
  });
  return {
    ...keys,
    sessionId: hello.session_id,
    sendSequence: 0n,
    receiveSequence: 0n,
  };
}

async function getChannel() {
  if (!channelPromise) {
    channelPromise = establishChannel().catch((error) => {
      channelPromise = undefined;
      throw error;
    });
  }
  return channelPromise;
}

function saveSessionCookie(setCookie) {
  if (!setCookie) return;
  if (/max-age=0/i.test(setCookie) || /survey_session=(?:""|);/i.test(setCookie)) {
    globalThis.localStorage.removeItem(cookieStorageKey);
    globalThis.localStorage.removeItem(cookieExpiryKey);
    return;
  }
  const match = /(?:^|;\s*)survey_session=([^;]*)/i.exec(setCookie);
  if (match?.[1]) {
    const maxAge = /;\s*max-age=(\d+)/i.exec(setCookie);
    globalThis.localStorage.setItem(cookieStorageKey, match[1]);
    if (maxAge) {
      globalThis.localStorage.setItem(
        cookieExpiryKey,
        String(Date.now() + Number(maxAge[1]) * 1000),
      );
    } else {
      globalThis.localStorage.removeItem(cookieExpiryKey);
    }
  }
}

async function encryptedRequest(channel, request) {
  let sessionCookie = globalThis.localStorage.getItem(cookieStorageKey);
  const expiry = Number(globalThis.localStorage.getItem(cookieExpiryKey));
  if (sessionCookie && expiry && expiry <= Date.now()) {
    globalThis.localStorage.removeItem(cookieStorageKey);
    globalThis.localStorage.removeItem(cookieExpiryKey);
    sessionCookie = null;
  }
  const requestRecord = {
    method: request.method,
    path: request.path,
    headers: request.headers,
    body: request.body,
    cookie: sessionCookie ? `survey_session=${sessionCookie}` : null,
  };
  const sequence = channel.sendSequence;
  const plaintext = encoder.encode(JSON.stringify(requestRecord));
  const ciphertext = new Uint8Array(await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: recordNonce(channel.clientToServerIv, sequence),
      additionalData: recordAad('client-to-server', sequence),
      tagLength: 128,
    },
    channel.clientToServerKey,
    plaintext,
  ));
  const response = await postJson('/secure/message', {
    session_id: channel.sessionId,
    sequence: sequence.toString(),
    ciphertext: toBase64(ciphertext),
  });
  const envelope = await response.json();
  if (envelope.sequence !== channel.receiveSequence.toString()) {
    throw new Error('Secure channel rejected: out-of-order server record');
  }
  const responseBytes = new Uint8Array(await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: recordNonce(channel.serverToClientIv, channel.receiveSequence),
      additionalData: recordAad('server-to-client', channel.receiveSequence),
      tagLength: 128,
    },
    channel.serverToClientKey,
    fromBase64(envelope.ciphertext),
  ));
  const result = JSON.parse(decoder.decode(responseBytes));
  channel.sendSequence += 1n;
  channel.receiveSequence += 1n;
  saveSessionCookie(result.set_cookie);
  return {
    status: result.status,
    text: decoder.decode(fromBase64(result.body)),
  };
}

export function secureRequest(path, options = {}) {
  const task = requestQueue.then(async () => {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const channel = await getChannel();
      try {
        return await encryptedRequest(channel, {
          path,
          method: options.method || 'GET',
          headers: options.headers || {},
          body: options.body ? toBase64(encoder.encode(options.body)) : '',
        });
      } catch (error) {
        channelPromise = undefined;
        if (attempt === 0 && error.status === 400) continue;
        throw error;
      }
    }
    throw new Error('Secure channel retry failed');
  });
  requestQueue = task.then(() => undefined, () => undefined);
  return task;
}

(function () {
  'use strict';
  function fromBase64(value) {
    return Uint8Array.from(atob(value), character => character.charCodeAt(0));
  }
  function toBase64(value) {
    return btoa(String.fromCharCode(...new Uint8Array(value)));
  }
  async function encrypt(payload, getChallenge) {
    if (!crypto.subtle) throw new Error('请通过 HTTPS 访问，并使用支持安全加密的浏览器');
    const challenge = await getChallenge();
    const publicKey = await crypto.subtle.importKey('spki', fromBase64(challenge.public_key),
      {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['encrypt']);
    const key = await crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, true, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoder = new TextEncoder();
    const ciphertext = await crypto.subtle.encrypt({name: 'AES-GCM', iv,
      additionalData: encoder.encode(challenge.challenge_id), tagLength: 128},
      key, encoder.encode(JSON.stringify(payload)));
    const wrapped = await crypto.subtle.encrypt({name: 'RSA-OAEP'}, publicKey,
      await crypto.subtle.exportKey('raw', key));
    return {challenge_id: challenge.challenge_id, encrypted_key: toBase64(wrapped),
      iv: toBase64(iv), ciphertext: toBase64(ciphertext)};
  }
  window.DevHubCrypto = {encrypt};
})();

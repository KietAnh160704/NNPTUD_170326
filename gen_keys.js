const crypto = require('crypto');
const fs = require('fs');

// Tạo cặp khóa RSA 2048 bits
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem'
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem'
  }
});

// Ghi ra file
fs.writeFileSync('private.key', privateKey);
fs.writeFileSync('public.key', publicKey);

console.log("---------------------------------------");
console.log("✅ Đã tạo thành công private.key và public.key");
console.log("---------------------------------------");
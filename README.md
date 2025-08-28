# Librería Criptográfica en JavaScript

Una librería completa de criptografía implementada en JavaScript puro, que incluye algoritmos de hash, cifrado simétrico y asimétrico.

## Características

- **Algoritmos de Hash**: MD5, SHA-1, SHA-256, SHA-512
- **Cifrado Simétrico**: AES (128, 192, 256 bits), DES
- **Cifrado Asimétrico**: RSA
- **Utilidades**: Generación de claves, salt, padding
- **Tests Unitarios**: Cobertura completa con Jest

## Instalación

```bash
npm install
```

## Uso

```javascript
const CryptoLib = require('./src/index');

// Hash
const hash = CryptoLib.Hash.sha256('Hello World');

// Cifrado AES
const encrypted = CryptoLib.Symmetric.aesEncrypt('Hello World', 'secretKey');
const decrypted = CryptoLib.Symmetric.aesDecrypt(encrypted, 'secretKey');

// Cifrado RSA
const { publicKey, privateKey } = CryptoLib.Asymmetric.generateRSAKeys();
const encrypted = CryptoLib.Asymmetric.rsaEncrypt('Hello World', publicKey);
const decrypted = CryptoLib.Asymmetric.rsaDecrypt(encrypted, privateKey);
```

## Tests

```bash
# Ejecutar todos los tests
npm test

# Tests en modo watch
npm run test:watch

# Tests con cobertura
npm run test:coverage
```

## Ejecutar Demo

```bash
npm start
```

## Estructura del Proyecto

```
├── src/
│   ├── index.js          # Punto de entrada principal
│   ├── hash.js           # Algoritmos de hash
│   ├── symmetric.js      # Cifrado simétrico
│   ├── asymmetric.js     # Cifrado asimétrico
│   └── utils.js          # Funciones de utilidad
├── tests/
│   ├── hash.test.js      # Tests para hash
│   ├── symmetric.test.js # Tests para cifrado simétrico
│   ├── asymmetric.test.js # Tests para cifrado asimétrico
│   └── utils.test.js     # Tests para utilidades
├── main.js               # Archivo principal para demostración
├── package.json          # Dependencias y scripts
└── README.md             # Este archivo
```

## Seguridad

⚠️ **Advertencia**: Esta librería es para fines educativos y de demostración. Para uso en producción, se recomienda usar librerías establecidas y auditadas como `crypto-js` o las APIs nativas de Node.js.

## Licencia

MIT

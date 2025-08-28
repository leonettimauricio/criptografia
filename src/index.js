/**
 * Librería Criptográfica - Punto de entrada principal
 * 
 * Esta librería proporciona funcionalidades completas de criptografía:
 * - Algoritmos de hash (MD5, SHA-1, SHA-256, SHA-512, etc.)
 * - Cifrado simétrico (AES, DES, Triple DES)
 * - Cifrado asimétrico (RSA)
 * - Utilidades criptográficas
 */

const Hash = require('./hash');
const Symmetric = require('./symmetric');
const Asymmetric = require('./asymmetric');
const CryptoUtils = require('./utils');

/**
 * Clase principal de la librería criptográfica
 */
class CryptoLibrary {
  constructor() {
    this.Hash = Hash;
    this.Symmetric = Symmetric;
    this.Asymmetric = Asymmetric;
    this.Utils = CryptoUtils;
  }

  /**
   * Obtiene información sobre la librería
   * @returns {object} Información de la librería
   */
  getInfo() {
    return {
      name: 'Crypto Library',
      version: '1.0.0',
      description: 'Librería completa de criptografía en JavaScript',
      algorithms: {
        hash: Hash.getAvailableAlgorithms(),
        symmetric: Symmetric.getAvailableAlgorithms(),
        asymmetric: ['RSA'],
        rsaHashAlgorithms: Asymmetric.getAvailableHashAlgorithms(),
        rsaKeySizes: Asymmetric.getAvailableKeySizes()
      }
    };
  }

  /**
   * Ejecuta una demostración completa de todas las funcionalidades
   * @returns {object} Resultados de la demostración
   */
  async runDemo() {
    console.log('🚀 Iniciando demostración de la librería criptográfica...\n');

    const results = {
      hash: {},
      symmetric: {},
      asymmetric: {},
      utils: {}
    };

    try {
      // Demostración de Hash
      console.log('📝 === DEMOSTRACIÓN DE HASH ===');
      const testString = 'Hello World!';
      results.hash.md5 = Hash.md5(testString);
      results.hash.sha256 = Hash.sha256(testString);
      results.hash.sha512 = Hash.sha512(testString);
      
      const hashWithSalt = Hash.generateHashWithSalt(testString);
      results.hash.hashWithSalt = hashWithSalt;
      
      console.log(`Texto original: "${testString}"`);
      console.log(`MD5: ${results.hash.md5}`);
      console.log(`SHA-256: ${results.hash.sha256}`);
      console.log(`SHA-512: ${results.hash.sha512}`);
      console.log(`Hash con salt: ${hashWithSalt.hash}`);
      console.log(`Salt: ${hashWithSalt.salt}`);
      console.log(`Verificación: ${Hash.verifyWithSalt(testString, hashWithSalt.hash, hashWithSalt.salt)}\n`);

      // Demostración de Cifrado Simétrico
      console.log('🔐 === DEMOSTRACIÓN DE CIFRADO SIMÉTRICO ===');
      const secretMessage = 'Mensaje secreto para cifrar';
      const aesKey = Symmetric.generateAESKey(256);
      
      const aesEncrypted = Symmetric.aesEncrypt(secretMessage, aesKey);
      const aesDecrypted = Symmetric.aesDecrypt(aesEncrypted, aesKey);
      
      results.symmetric.aes = {
        original: secretMessage,
        encrypted: aesEncrypted,
        decrypted: aesDecrypted,
        key: aesKey
      };
      
      console.log(`Mensaje original: "${secretMessage}"`);
      console.log(`Clave AES-256: ${aesKey}`);
      console.log(`Cifrado: ${aesEncrypted.encrypted}`);
      console.log(`IV: ${aesEncrypted.iv}`);
      console.log(`Descifrado: "${aesDecrypted}"`);
      console.log(`Verificación: ${secretMessage === aesDecrypted}\n`);

      // Demostración de Cifrado Asimétrico
      console.log('🔑 === DEMOSTRACIÓN DE CIFRADO ASIMÉTRICO ===');
      const rsaKeys = Asymmetric.generateRSAKeys(1024);
      const rsaMessage = 'Mensaje para RSA';
      
      const rsaEncrypted = Asymmetric.rsaEncrypt(rsaMessage, rsaKeys.publicKey);
      const rsaDecrypted = Asymmetric.rsaDecrypt(rsaEncrypted, rsaKeys.privateKey);
      
      const rsaSignature = Asymmetric.rsaSign(rsaMessage, rsaKeys.privateKey);
      const rsaVerified = Asymmetric.rsaVerify(rsaMessage, rsaSignature, rsaKeys.publicKey);
      
      results.asymmetric.rsa = {
        original: rsaMessage,
        encrypted: rsaEncrypted,
        decrypted: rsaDecrypted,
        signature: rsaSignature,
        verified: rsaVerified,
        keys: {
          publicKey: rsaKeys.publicKey.substring(0, 100) + '...',
          privateKey: rsaKeys.privateKey.substring(0, 100) + '...',
          bits: rsaKeys.bits
        }
      };
      
      console.log(`Mensaje original: "${rsaMessage}"`);
      console.log(`Clave pública (truncada): ${rsaKeys.publicKey.substring(0, 100)}...`);
      console.log(`Cifrado: ${rsaEncrypted}`);
      console.log(`Descifrado: "${rsaDecrypted}"`);
      console.log(`Firma: ${rsaSignature}`);
      console.log(`Verificación de firma: ${rsaVerified}\n`);

      // Demostración de Utilidades
      console.log('🛠️ === DEMOSTRACIÓN DE UTILIDADES ===');
      const salt = CryptoUtils.generateSalt(16);
      const randomKey = CryptoUtils.generateKey(32);
      const base64String = CryptoUtils.toBase64('Texto para base64');
      const hexString = CryptoUtils.toHex('Texto para hex');
      
      results.utils = {
        salt,
        randomKey,
        base64String,
        hexString,
        fromBase64: CryptoUtils.fromBase64(base64String),
        fromHex: CryptoUtils.fromHex(hexString)
      };
      
      console.log(`Salt generado: ${salt}`);
      console.log(`Clave aleatoria: ${randomKey}`);
      console.log(`Base64: ${base64String}`);
      console.log(`Hex: ${hexString}`);
      console.log(`Desde Base64: "${CryptoUtils.fromBase64(base64String)}"`);
      console.log(`Desde Hex: "${CryptoUtils.fromHex(hexString)}"\n`);

      console.log('✅ Demostración completada exitosamente!\n');
      
    } catch (error) {
      console.error('❌ Error en la demostración:', error.message);
      throw error;
    }

    return results;
  }

  /**
   * Valida que todas las funcionalidades estén funcionando correctamente
   * @returns {object} Resultado de la validación
   */
  async validate() {
    const results = {
      hash: {},
      symmetric: {},
      asymmetric: {},
      utils: {},
      overall: true
    };

    try {
      // Validar Hash
      const testString = 'test';
      results.hash.md5 = Hash.md5(testString) === '098f6bcd4621d373cade4e832627b4f6';
      results.hash.sha256 = Hash.sha256(testString) === '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
      
      // Validar Cifrado Simétrico
      const message = 'test message';
      const key = 'testkey123456789012345678901234567890';
      const encrypted = Symmetric.aesEncrypt(message, key);
      const decrypted = Symmetric.aesDecrypt(encrypted, key);
      results.symmetric.aes = message === decrypted;
      
      // Validar Cifrado Asimétrico
      const rsaKeys = Asymmetric.generateRSAKeys(1024);
      const rsaMessage = 'test';
      const rsaEncrypted = Asymmetric.rsaEncrypt(rsaMessage, rsaKeys.publicKey);
      const rsaDecrypted = Asymmetric.rsaDecrypt(rsaEncrypted, rsaKeys.privateKey);
      results.asymmetric.rsa = rsaMessage === rsaDecrypted;
      
      // Validar Utilidades
      const testInput = 'test';
      results.utils.base64 = CryptoUtils.fromBase64(CryptoUtils.toBase64(testInput)) === testInput;
      results.utils.hex = CryptoUtils.fromHex(CryptoUtils.toHex(testInput)) === testInput;
      
      // Verificar resultado general
      const allResults = [
        ...Object.values(results.hash),
        ...Object.values(results.symmetric),
        ...Object.values(results.asymmetric),
        ...Object.values(results.utils)
      ];
      
      results.overall = allResults.every(result => result === true);
      
    } catch (error) {
      results.overall = false;
      results.error = error.message;
    }

    return results;
  }
}

// Crear instancia de la librería
const cryptoLib = new CryptoLibrary();

// Exportar la instancia y las clases individuales
module.exports = {
  CryptoLibrary,
  Hash,
  Symmetric,
  Asymmetric,
  CryptoUtils,
  default: cryptoLib
};

// También exportar la instancia por defecto
module.exports = cryptoLib;

/**
 * Módulo de cifrado asimétrico (RSA)
 */

const crypto = require('crypto');
const CryptoUtils = require('./utils');

class Asymmetric {
  /**
   * Genera un par de claves RSA
   * @param {number} bits - Tamaño de la clave en bits (1024, 2048, 4096)
   * @returns {object} Objeto con clave pública y privada
   */
  static generateRSAKeys(bits = 2048) {
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: bits,
        publicKeyEncoding: {
          type: 'spki',
          format: 'pem'
        },
        privateKeyEncoding: {
          type: 'pkcs8',
          format: 'pem'
        }
      });

      return {
        publicKey,
        privateKey,
        bits: bits
      };
    } catch (error) {
      throw new Error(`Error generando claves RSA: ${error.message}`);
    }
  }

  /**
   * Cifra datos usando RSA con clave pública
   * @param {string} data - Datos a cifrar
   * @param {string} publicKey - Clave pública RSA
   * @param {string} encoding - Codificación de salida (hex, base64)
   * @returns {string} Datos cifrados
   */
  static rsaEncrypt(data, publicKey, encoding = 'base64') {
    try {
      const dataBuffer = CryptoUtils.stringToBuffer(data);
      
      // RSA tiene limitaciones de tamaño, dividir en chunks si es necesario
      const maxChunkSize = 190; // Para RSA 1024 bits con OAEP
      const chunks = [];
      
      for (let i = 0; i < dataBuffer.length; i += maxChunkSize) {
        const chunk = dataBuffer.slice(i, i + maxChunkSize);
              const encryptedChunk = crypto.publicEncrypt(
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_OAEP_PADDING
        },
        chunk
      );
        chunks.push(encryptedChunk);
      }

      const encrypted = Buffer.concat(chunks);
      return encoding === 'hex' ? encrypted.toString('hex') : encrypted.toString('base64');
    } catch (error) {
      throw new Error(`Error en cifrado RSA: ${error.message}`);
    }
  }

  /**
   * Descifra datos usando RSA con clave privada
   * @param {string} encryptedData - Datos cifrados
   * @param {string} privateKey - Clave privada RSA
   * @param {string} encoding - Codificación de entrada (hex, base64)
   * @returns {string} Datos descifrados
   */
  static rsaDecrypt(encryptedData, privateKey, encoding = 'base64') {
    try {
      const encryptedBuffer = encoding === 'hex' 
        ? Buffer.from(encryptedData, 'hex') 
        : Buffer.from(encryptedData, 'base64');

      // RSA tiene limitaciones de tamaño, dividir en chunks si es necesario
      const maxChunkSize = 128; // Para RSA 1024 bits con OAEP
      const chunks = [];
      
      for (let i = 0; i < encryptedBuffer.length; i += maxChunkSize) {
        const chunk = encryptedBuffer.slice(i, i + maxChunkSize);
              const decryptedChunk = crypto.privateDecrypt(
        {
          key: privateKey,
          padding: crypto.constants.RSA_PKCS1_OAEP_PADDING
        },
        chunk
      );
        chunks.push(decryptedChunk);
      }

      const decrypted = Buffer.concat(chunks);
      return CryptoUtils.bufferToString(decrypted);
    } catch (error) {
      throw new Error(`Error en descifrado RSA: ${error.message}`);
    }
  }

  /**
   * Firma datos usando RSA con clave privada
   * @param {string} data - Datos a firmar
   * @param {string} privateKey - Clave privada RSA
   * @param {string} algorithm - Algoritmo de hash para la firma (sha256, sha512)
   * @param {string} encoding - Codificación de salida (hex, base64)
   * @returns {string} Firma digital
   */
  static rsaSign(data, privateKey, algorithm = 'sha256', encoding = 'base64') {
    try {
      const dataBuffer = CryptoUtils.stringToBuffer(data);
      
      const signature = crypto.sign(algorithm, dataBuffer, {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_PADDING
      });

      return encoding === 'hex' ? signature.toString('hex') : signature.toString('base64');
    } catch (error) {
      throw new Error(`Error en firma RSA: ${error.message}`);
    }
  }

  /**
   * Verifica una firma RSA usando la clave pública
   * @param {string} data - Datos originales
   * @param {string} signature - Firma a verificar
   * @param {string} publicKey - Clave pública RSA
   * @param {string} algorithm - Algoritmo de hash usado en la firma
   * @param {string} encoding - Codificación de la firma (hex, base64)
   * @returns {boolean} True si la firma es válida
   */
  static rsaVerify(data, signature, publicKey, algorithm = 'sha256', encoding = 'base64') {
    try {
      const dataBuffer = CryptoUtils.stringToBuffer(data);
      const signatureBuffer = encoding === 'hex' 
        ? Buffer.from(signature, 'hex') 
        : Buffer.from(signature, 'base64');

      const isValid = crypto.verify(algorithm, dataBuffer, {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_PADDING
      }, signatureBuffer);

      return isValid;
    } catch (error) {
      throw new Error(`Error en verificación RSA: ${error.message}`);
    }
  }

  /**
   * Genera un par de claves RSA y las exporta en diferentes formatos
   * @param {number} bits - Tamaño de la clave en bits
   * @returns {object} Objeto con claves en diferentes formatos
   */
  static generateAndExportRSAKeys(bits = 2048) {
    try {
      const keys = this.generateRSAKeys(bits);
      
      // Convertir a diferentes formatos
      const publicKeyBuffer = crypto.createPublicKey(keys.publicKey);
      const privateKeyBuffer = crypto.createPrivateKey(keys.privateKey);

      return {
        ...keys,
        publicKeyBuffer: publicKeyBuffer.export({ type: 'spki', format: 'der' }),
        privateKeyBuffer: privateKeyBuffer.export({ type: 'pkcs8', format: 'der' }),
        publicKeyHex: Buffer.from(keys.publicKey).toString('hex'),
        privateKeyHex: Buffer.from(keys.privateKey).toString('hex')
      };
    } catch (error) {
      throw new Error(`Error exportando claves RSA: ${error.message}`);
    }
  }

  /**
   * Calcula el hash de una clave pública para identificación
   * @param {string} publicKey - Clave pública RSA
   * @param {string} algorithm - Algoritmo de hash (sha256, sha512)
   * @returns {string} Hash de la clave pública
   */
  static getPublicKeyFingerprint(publicKey, algorithm = 'sha256') {
    try {
      const publicKeyBuffer = crypto.createPublicKey(publicKey);
      const der = publicKeyBuffer.export({ type: 'spki', format: 'der' });
      return crypto.createHash(algorithm).update(der).digest('hex');
    } catch (error) {
      throw new Error(`Error calculando fingerprint: ${error.message}`);
    }
  }

  /**
   * Valida el formato de una clave RSA
   * @param {string} key - Clave a validar
   * @param {string} type - Tipo de clave (public, private)
   * @returns {boolean} True si la clave es válida
   */
  static validateRSAKey(key, type = 'public') {
    try {
      if (type === 'public') {
        crypto.createPublicKey(key);
      } else {
        crypto.createPrivateKey(key);
      }
      return true;
    } catch (error) {
      return false;
    }
  }

  /**
   * Lista todos los algoritmos de hash disponibles para RSA
   * @returns {Array} Array con nombres de algoritmos
   */
  static getAvailableHashAlgorithms() {
    return ['sha1', 'sha256', 'sha384', 'sha512'];
  }

  /**
   * Lista todos los tamaños de clave RSA disponibles
   * @returns {Array} Array con tamaños de clave en bits
   */
  static getAvailableKeySizes() {
    return [1024, 2048, 4096];
  }
}

module.exports = Asymmetric;

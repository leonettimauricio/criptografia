/**
 * Módulo de cifrado simétrico (AES, DES)
 */

const crypto = require('crypto');
const CryptoUtils = require('./utils');

class Symmetric {
  /**
   * Cifra datos usando AES
   * @param {string} data - Datos a cifrar
   * @param {string} key - Clave de cifrado
   * @param {string} algorithm - Algoritmo AES (aes-128-cbc, aes-192-cbc, aes-256-cbc)
   * @param {string} encoding - Codificación de salida (hex, base64)
   * @returns {object} Objeto con datos cifrados e IV
   */
  static aesEncrypt(data, key, algorithm = 'aes-256-cbc', encoding = 'hex') {
    try {
      const dataBuffer = CryptoUtils.stringToBuffer(data);
      const keyBuffer = CryptoUtils.stringToBuffer(key);
      
      // Ajustar la clave según el algoritmo
      let adjustedKey = keyBuffer;
      if (algorithm.includes('128')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest().slice(0, 16);
      } else if (algorithm.includes('192')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest().slice(0, 24);
      } else if (algorithm.includes('256')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest();
      }

      const iv = CryptoUtils.generateIV(16);
      const cipher = crypto.createCipheriv(algorithm, adjustedKey, iv);
      cipher.setAutoPadding(false);

      const paddedData = CryptoUtils.pkcs7Pad(dataBuffer, 16);
      let encrypted = cipher.update(paddedData);
      encrypted = Buffer.concat([encrypted, cipher.final()]);

      const result = {
        encrypted: encoding === 'base64' ? encrypted.toString('base64') : encrypted.toString('hex'),
        iv: iv.toString('hex'),
        algorithm: algorithm
      };

      return result;
    } catch (error) {
      throw new Error(`Error en cifrado AES: ${error.message}`);
    }
  }

  /**
   * Descifra datos usando AES
   * @param {string|object} encryptedData - Datos cifrados o objeto con datos cifrados e IV
   * @param {string} key - Clave de descifrado
   * @param {string} algorithm - Algoritmo AES usado
   * @param {string} encoding - Codificación de entrada (hex, base64)
   * @returns {string} Datos descifrados
   */
  static aesDecrypt(encryptedData, key, algorithm = 'aes-256-cbc', encoding = 'hex') {
    try {
      let encrypted, iv;
      
      if (typeof encryptedData === 'object') {
        encrypted = encryptedData.encrypted;
        iv = encryptedData.iv;
        algorithm = encryptedData.algorithm || algorithm;
      } else {
        throw new Error('Se requiere objeto con datos cifrados e IV');
      }

      const keyBuffer = CryptoUtils.stringToBuffer(key);
      const ivBuffer = Buffer.from(iv, 'hex');
      
      // Ajustar la clave según el algoritmo
      let adjustedKey = keyBuffer;
      if (algorithm.includes('128')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest().slice(0, 16);
      } else if (algorithm.includes('192')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest().slice(0, 24);
      } else if (algorithm.includes('256')) {
        adjustedKey = crypto.createHash('sha256').update(keyBuffer).digest();
      }

      const encryptedBuffer = encoding === 'base64' 
        ? Buffer.from(encrypted, 'base64') 
        : Buffer.from(encrypted, 'hex');

      const decipher = crypto.createDecipheriv(algorithm, adjustedKey, ivBuffer);
      decipher.setAutoPadding(false);

      let decrypted = decipher.update(encryptedBuffer);
      decrypted = Buffer.concat([decrypted, decipher.final()]);

      const unpaddedData = CryptoUtils.pkcs7Unpad(decrypted);
      return CryptoUtils.bufferToString(unpaddedData);
    } catch (error) {
      throw new Error(`Error en descifrado AES: ${error.message}`);
    }
  }

  /**
   * Cifra datos usando DES (no soportado en Node.js moderno)
   * @param {string} data - Datos a cifrar
   * @param {string} key - Clave de cifrado (8 bytes)
   * @param {string} encoding - Codificación de salida (hex, base64)
   * @returns {object} Objeto con datos cifrados e IV
   */
  static desEncrypt(data, key, encoding = 'hex') {
    throw new Error('DES ya no está soportado en Node.js moderno. Use AES en su lugar.');
  }

  /**
   * Descifra datos usando DES (no soportado en Node.js moderno)
   * @param {string|object} encryptedData - Datos cifrados o objeto con datos cifrados e IV
   * @param {string} key - Clave de descifrado
   * @param {string} encoding - Codificación de entrada (hex, base64)
   * @returns {string} Datos descifrados
   */
  static desDecrypt(encryptedData, key, encoding = 'hex') {
    throw new Error('DES ya no está soportado en Node.js moderno. Use AES en su lugar.');
  }

  /**
   * Cifra datos usando Triple DES (no soportado en Node.js moderno)
   * @param {string} data - Datos a cifrar
   * @param {string} key - Clave de cifrado (24 bytes)
   * @param {string} encoding - Codificación de salida (hex, base64)
   * @returns {object} Objeto con datos cifrados e IV
   */
  static tripleDesEncrypt(data, key, encoding = 'hex') {
    throw new Error('Triple DES ya no está soportado en Node.js moderno. Use AES en su lugar.');
  }

  /**
   * Descifra datos usando Triple DES (no soportado en Node.js moderno)
   * @param {string|object} encryptedData - Datos cifrados o objeto con datos cifrados e IV
   * @param {string} key - Clave de descifrado
   * @param {string} encoding - Codificación de entrada (hex, base64)
   * @returns {string} Dat restringido
   */
  static tripleDesDecrypt(encryptedData, key, encoding = 'hex') {
    throw new Error('Triple DES ya no está soportado en Node.js moderno. Use AES en su lugar.');
  }

  /**
   * Genera una clave aleatoria para AES
   * @param {number} bits - Tamaño de la clave en bits (128, 192, 256)
   * @returns {string} Clave en formato hexadecimal
   */
  static generateAESKey(bits = 256) {
    const bytes = bits / 8;
    return CryptoUtils.generateKey(bytes);
  }

  /**
   * Genera una clave aleatoria para DES
   * @returns {string} Clave en formato hexadecimal
   */
  static generateDESKey() {
    return CryptoUtils.generateKey(8);
  }

  /**
   * Genera una clave aleatoria para Triple DES
   * @returns {string} Clave en formato hexadecimal
   */
  static generateTripleDESKey() {
    return CryptoUtils.generateKey(24);
  }

  /**
   * Lista todos los algoritmos de cifrado simétrico disponibles
   * @returns {Array} Array con nombres de algoritmos
   */
  static getAvailableAlgorithms() {
    return ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc'];
  }
}

module.exports = Symmetric;
